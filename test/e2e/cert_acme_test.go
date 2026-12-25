package e2e_test

import (
	"context"
	"crypto"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
)

// ACME through the control service against the fake server: only an
// administrator orders; the host agent makes the key (sealed on install, the
// CTL never sees it), the CTL answers the HTTP-01 challenge of the order
// in progress and nothing else; the account key is sealed in ctl.db and
// reused by the next order; without a configured directory it is refused.
func TestCertACMEIssue(t *testing.T) {
	t.Parallel()
	w := world.NewWith(t, world.Options{ACME: true})
	p := api.CertACMEParams{Name: "web", Domains: []string{"web.example.org", "www.example.org"}}
	if err := w.As("bob", api.OpCertACME, p, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob ordered: %v", err)
	}
	var res api.CertResult
	w.Must("alice", api.OpCertACME, p, &res)
	if res.OpID == "" || res.Cert.Source != "acme" || res.Cert.Issuer != "fake acme ca" || len(res.Cert.Domains) != 2 {
		t.Fatalf("issued %+v", res)
	}
	cred, _, err := w.Files.ReadFile("/aircreach/.airctl/secrets/certs/web/key.cred", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	k, err := x509.ParsePKCS8PrivateKey(w.Creds.Decrypt(cred))
	if err != nil {
		t.Fatal(err)
	}
	chain, _, _ := w.Files.ReadFile("/aircreach/.airctl/secrets/certs/web/chain.pem", 1<<20)
	if leafKeyOf(t, string(chain)) != pubOf(t, k) {
		t.Fatal("the installed chain does not certify the sealed key")
	}
	if len(w.ACME.Fetches) != 2 {
		t.Fatalf("validations %v", w.ACME.Fetches)
	}
	for _, f := range w.ACME.Fetches {
		if !strings.HasSuffix(f, " 200") {
			t.Fatalf("validation %s", f)
		}
	}
	// the account key is sealed (not in clear in ctl.db) and reused
	account := func() port.ACMEAccount {
		var a port.ACMEAccount
		if err := w.CTLDB.Read(context.Background(), func(tx port.Tx) error {
			var err error
			a, err = tx.GetACMEAccount(w.ACME.Directory())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return a
	}
	first := account()
	der, err := w.MasterKey.Open(port.Binding{Table: "acme_accounts", Row: w.ACME.Directory(), Purpose: "acme-account"}, first.Sealed)
	if err != nil {
		t.Fatalf("the account key does not open under its binding: %v", err)
	}
	if _, err := x509.ParsePKCS8PrivateKey(der); err != nil || strings.Contains(string(first.Sealed), string(der[:16])) {
		t.Fatal("the account key is not sealed")
	}
	if l := leaks(t, w, der, nil); len(l) > 0 {
		t.Fatalf("the account key in clear in %v", l)
	}
	w.Must("alice", api.OpCertACME, api.CertACMEParams{Name: "web", Domains: []string{"web.example.org"}}, nil)
	if second := account(); second.KID != first.KID || string(second.Sealed) != string(first.Sealed) {
		t.Fatal("the second order did not reuse the account")
	}
	// a token of no order in progress, another path, another method: 404
	web := httptest.NewServer(&ctlserver.Server{Challenge: w.CTL.Challenges.Answer})
	defer web.Close()
	for _, u := range []string{"/.well-known/acme-challenge/" + strings.Fields(w.ACME.Fetches[0])[1], "/.well-known/acme-challenge/", "/.well-known/acme-challenge/a/b", "/api/session", "/.well-known/other"} {
		res, err := http.Get(web.URL + u)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode == http.StatusOK {
			t.Errorf("%s answered %d", u, res.StatusCode)
		}
	}
}

// The host agent restarting while an order is in flight loses the staged key:
// cert.install answers AIR-NOT-FOUND, and the control service keeps no record
// of the certificate and the host agent no
// file. The keygen read is the CTL link's alone, and the host agent's journal
// keeps its name and fingerprint (never the handle).
func TestCertACMERestartLosesTheKey(t *testing.T) {
	t.Parallel()
	w := world.NewWith(t, world.Options{ACME: true})
	if err := w.As("alice", api.OpSystemCertKeygen, api.CertKeygenParams{Name: "web", Domains: []string{"web.example.org"}}, nil); err == nil {
		t.Fatal("a user called system.cert.keygen")
	}
	w.ACME.BeforeFinalize = func() { w.ACME.BeforeFinalize = nil; w.Restart() }
	err := w.As("alice", api.OpCertACME, api.CertACMEParams{Name: "web", Domains: []string{"web.example.org"}}, nil)
	if world.Code(err) != api.CodeNotFound {
		t.Fatalf("an order across a daemon restart: %v", err)
	}
	if err := w.As("alice", api.OpCertShow, api.NameParams{Name: "web"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("a record after the failed order: %v", err)
	}
	// The ACME registration ceremony commits the registered account durably
	// before ordering so a failed order never orphans the remote ACME account.
	if err := w.CTLDB.Read(context.Background(), func(tx port.Tx) error {
		acct, err := tx.GetACMEAccount(w.ACME.Directory())
		if err != nil {
			return err
		}
		if acct.KID == "" || strings.HasPrefix(acct.KID, "pending:") {
			t.Fatalf("expected confirmed ACME account KID, got %q", acct.KID)
		}
		return nil
	}); err != nil {
		t.Fatalf("the registered ACME account was lost after failed order: %v", err)
	}
	for f := range w.Files.M {
		if strings.Contains(f, "/secrets/certs/web") && !strings.HasSuffix(f, "/secrets/certs/web") {
			t.Fatalf("the failed order left %s", f)
		}
	}
	raw, err := sql.Open("sqlite", "file:"+w.DBPath+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var subject, planJSON, state string
	if err := raw.QueryRow("SELECT subject, plan, state FROM operations WHERE type = ? ORDER BY rowid DESC LIMIT 1", string(api.OpSystemCertKeygen)).Scan(&subject, &planJSON, &state); err != nil {
		t.Fatal(err)
	}
	var rec map[string]string
	if err := json.Unmarshal([]byte(planJSON), &rec); err != nil || subject != "web" || rec["name"] != "web" || len(rec["fingerprint"]) != 64 || len(rec) != 2 || state != "committed" {
		t.Fatalf("keygen journal: %s %s %s %v", subject, planJSON, state, err)
	}
}

// Without an acme section the order is refused.
func TestCertACMEUnconfigured(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := w.As("alice", api.OpCertACME, api.CertACMEParams{Name: "web", Domains: []string{"web.example.org"}}, nil); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("order without a directory: %v", err)
	}
}

func leafKeyOf(t *testing.T, chain string) string {
	t.Helper()
	b, _ := pem.Decode([]byte(chain))
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(c.PublicKey)
	return string(der)
}

func pubOf(t *testing.T, k any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(k.(crypto.Signer).Public())
	if err != nil {
		t.Fatal(err)
	}
	return string(der)
}
