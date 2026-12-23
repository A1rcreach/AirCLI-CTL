package e2e_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/cert"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dcert "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/cert"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func renewWorld(t *testing.T) (*world.World, *hostfake.Clock) {
	t.Helper()
	clk := &hostfake.Clock{}
	clk.Set(time.Now())
	w := world.NewWith(t, world.Options{ACME: true, Clock: clk})
	return w, clk
}

func certRec(t *testing.T, w *world.World, name string) dcert.Cert {
	t.Helper()
	var c dcert.Cert
	if err := w.CTLDB.Read(context.Background(), func(tx port.Tx) error {
		var err error
		c, err = tx.GetCert(name)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return c
}

func ctlCount(t *testing.T, w *world.World, q string, args ...any) int {
	t.Helper()
	raw, err := sql.Open("sqlite", "file:"+w.CTLDBPath+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var n int
	if err := raw.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// renewAs runs cert.renew as the renewal principal under requestID, as
// the scan does (a crash rerun uses the same id).
func renewAs(w *world.World, requestID string, op api.Op, params any) *api.Error {
	return internalAs(w, module.RenewPrincipal, requestID, op, params)
}

// internalAs dispatches op as the internal principal.
func internalAs(w *world.World, principal, requestID string, op api.Op, params any) *api.Error {
	raw, _ := json.Marshal(params)
	var out *api.Error
	w.CTL.Dispatcher.Dispatch(context.Background(), module.InternalCaller(principal), requestID, api.Request{ID: "t", Op: op, Params: raw},
		func(r api.Response) bool { out = r.Error; return true })
	return out
}

// An ACME certificate is renewed by the hourly scan once a third of its
// lifetime is left: through the dispatcher as system:cert-renew (audited
// with reason auto-renew), with a new order, a new key and a new record;
// no expiry notice is sent for it. Run again under the same request id
// (a crash rerun) the renewal orders nothing.
func TestCertAutoRenew(t *testing.T) {
	t.Parallel()
	w, clk := renewWorld(t)
	w.Must("alice", api.OpCertACME, api.CertACMEParams{Name: "web", Domains: []string{"web.example.org"}}, nil)
	first := certRec(t, w, "web")
	w.CTL.Cert.Scan(context.Background())
	if w.ACME.Orders != 1 {
		t.Fatalf("a fresh certificate was renewed (%d orders)", w.ACME.Orders)
	}
	w.ACME.Lifetime = 120 * 24 * time.Hour
	clk.Set(time.Unix(first.RenewAt(), 0))
	w.CTL.Cert.Scan(context.Background())
	got := certRec(t, w, "web")
	if w.ACME.Orders != 2 || got.NotAfter <= first.NotAfter || got.Fingerprint == first.Fingerprint || got.Source != dcert.SourceACME {
		t.Fatalf("not renewed: orders %d, %+v", w.ACME.Orders, got)
	}
	if n := ctlCount(t, w, "SELECT count(*) FROM audit WHERE op='cert.renew' AND phase='intent' AND account=? AND reason_code='auto-renew' AND decision='allow' AND request_id=?", module.RenewPrincipal, cert.RenewID(first)); n != 1 {
		t.Fatalf("renewal intents %d", n)
	}
	if n := ctlCount(t, w, "SELECT count(*) FROM notifications WHERE topic LIKE 'cert.%'"); n != 0 {
		t.Fatalf("%d certificate notifications for a renewed certificate", n)
	}
	// the same request again: its plan is committed, nothing is ordered
	if err := renewAs(w, cert.RenewID(first), api.OpCertRenew, api.NameParams{Name: "web"}); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	if w.ACME.Orders != 2 || certRec(t, w, "web").Fingerprint != got.Fingerprint {
		t.Fatal("the rerun ordered again")
	}
}

// A failed renewal tells the administrators once per expiry date and is
// not tried again for six hours (the backoff is in the record); after the
// backoff it is tried again and succeeds.
func TestCertRenewBackoff(t *testing.T) {
	t.Parallel()
	w, clk := renewWorld(t)
	w.Must("alice", api.OpCertACME, api.CertACMEParams{Name: "web", Domains: []string{"web.example.org"}}, nil)
	first := certRec(t, w, "web")
	w.ACME.Refuse = true
	clk.Set(time.Unix(first.RenewAt(), 0))
	w.CTL.Cert.Scan(context.Background())
	rec := certRec(t, w, "web")
	if rec.RenewAfter != clk.Now().Add(cert.RenewBackoff).Unix() || rec.Fingerprint != first.Fingerprint {
		t.Fatalf("after a failure: %+v", rec)
	}
	failed := func() int {
		return ctlCount(t, w, "SELECT count(*) FROM notifications WHERE topic='cert.renewal_failed' AND subject='web'")
	}
	tried := func() int {
		return ctlCount(t, w, "SELECT count(*) FROM audit WHERE op='cert.renew' AND phase='intent'")
	}
	if failed() != 1 || tried() != 1 {
		t.Fatalf("notices %d, tries %d", failed(), tried())
	}
	clk.Advance(cert.RenewBackoff - time.Minute)
	w.CTL.Cert.Scan(context.Background())
	if tried() != 1 {
		t.Fatal("tried again within the backoff")
	}
	clk.Advance(time.Minute)
	w.CTL.Cert.Scan(context.Background())
	if tried() != 2 || failed() != 1 {
		t.Fatalf("after the backoff: tries %d, notices %d", tried(), failed())
	}
	w.ACME.Refuse = false
	clk.Advance(cert.RenewBackoff)
	w.CTL.Cert.Scan(context.Background())
	if got := certRec(t, w, "web"); got.Fingerprint == first.Fingerprint || got.RenewAfter != 0 {
		t.Fatalf("not renewed after the backoff: %+v", got)
	}
}

// An expiring certificate (here imported: never renewed) is notified once
// per expiry date, within cert.notice_days.
func TestExpiryNotice(t *testing.T) {
	t.Parallel()
	w, clk := renewWorld(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	w.Must("alice", api.OpCertImport, api.CertImportParams{Name: "site", Chain: signFor(t, k.Public(), []string{"site.example.org"}),
		Key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}, nil)
	rec := certRec(t, w, "site")
	notices := func() int {
		return ctlCount(t, w, "SELECT count(*) FROM notifications WHERE topic='cert.expiring' AND subject='site'")
	}
	clk.Set(time.Unix(rec.NotAfter, 0).Add(-22 * 24 * time.Hour))
	w.CTL.Cert.Scan(context.Background())
	if notices() != 0 {
		t.Fatal("notified 22 days ahead (setting 21)")
	}
	clk.Advance(2 * 24 * time.Hour)
	w.CTL.Cert.Scan(context.Background())
	w.CTL.Cert.Scan(context.Background())
	clk.Advance(5 * 24 * time.Hour)
	w.CTL.Cert.Scan(context.Background())
	if notices() != 1 || certRec(t, w, "site").NotifiedFor != rec.NotAfter {
		t.Fatalf("notices %d, record %+v", notices(), certRec(t, w, "site"))
	}
	if n := ctlCount(t, w, "SELECT count(*) FROM audit WHERE op='cert.renew'"); n != 0 {
		t.Fatal("an imported certificate was renewed")
	}
}

// Each internal principal runs its one operation and nothing else, the
// other principals' operations included: through the real dispatcher every
// other request is denied (audited with internal-op) before its handler;
// and no account, an administrator included, runs a principal's operation.
func TestInternalPrincipalsOnlyOwnOp(t *testing.T) {
	t.Parallel()
	w, _ := renewWorld(t)
	w.Must("alice", api.OpCertACME, api.CertACMEParams{Name: "web", Domains: []string{"web.example.org"}}, nil)
	type req struct {
		op     api.Op
		params any
	}
	renew := req{api.OpCertRenew, api.NameParams{Name: "web"}}
	correct := req{api.OpReconcileCorrect, api.ReconcileCorrectParams{Service: "web", Actions: []string{"start"}}}
	redeliver := req{api.OpServiceRedeliver, api.ServiceRedeliverParams{Service: "web", Secret: "tok"}}
	others := []req{{api.OpCertDelete, api.NameParams{Name: "web"}}, {api.OpHostUserList, struct{}{}},
		{api.OpCertACME, api.CertACMEParams{Name: "web2", Domains: []string{"web2.example.org"}}}}
	own := map[string]req{module.RenewPrincipal: renew, module.ReconcilePrincipal: correct, module.RotationPrincipal: redeliver}
	for principal, mine := range own {
		denied := 0
		for _, c := range append(others, renew, correct, redeliver) {
			if c.op == mine.op {
				continue
			}
			if err := internalAs(w, principal, "misuse-"+strings.ReplaceAll(principal, ":", "-")+"-"+string(c.op), c.op, c.params); err == nil || err.Code != api.CodeDenied {
				t.Errorf("%s as %s: %v", c.op, principal, err)
			}
			denied++
		}
		if n := ctlCount(t, w, "SELECT count(*) FROM audit WHERE account=? AND decision='deny' AND reason_code='internal-op'", principal); n != denied {
			t.Fatalf("%s: denied intents %d, want %d", principal, n, denied)
		}
	}
	for _, c := range []req{renew, correct, redeliver} {
		if err := w.As("alice", c.op, c.params, nil); world.Code(err) != api.CodeDenied {
			t.Fatalf("an administrator ran %s: %v", c.op, err)
		}
	}
}
