//go:build harness

package acceptance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// cert import and cert delete keep their record as the pending change of
// their plan: the control service dies at each ctl.plan point and, restarted,
// settles the request; the record in ctl.db agrees with the host agent's files
// (present after a committed import, gone after a committed delete).
func TestCR_CTLCertCrash(t *testing.T) {
	const name = "crctlc"
	dir := root + "/.airctl/secrets/certs/" + name
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	ca, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "crash ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(nil, tmpl, tmpl, ca.Public(), ca)
	caCert, _ := x509.ParseCertificate(caDER)
	leafDER, _ := x509.CreateCertificate(nil, &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"crash.example.org"}, NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter}, caCert, k.Public(), ca)
	// the key file is adm1's (the CLI requires it); a fresh one per case in
	// a directory of the test's own, so it can be replaced and removed
	tmp, err := os.MkdirTemp("", "crctlc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	if err := os.Chmod(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	chainFile, keyFile := tmp+"/chain.pem", tmp+"/key.pem"
	if err := os.WriteFile(chainFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	uid, err := sh("id", "-u", "adm1")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(uid))
	writeKey := func(t *testing.T) {
		_ = os.Remove(keyFile)
		if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Chown(keyFile, n, -1)
	}
	recorded := func() bool { return as("adm1", "cert", "show", name).Code == 0 }
	withCrashCTL(t, func() {
		defer q("cert", "delete", name)
		for _, c := range []struct {
			op    api.Op
			setup func(t *testing.T)
			run   []string
			// present is whether the certificate exists once the plan committed
			present bool
		}{
			{api.OpCertImport, func(t *testing.T) { q("cert", "delete", name); writeKey(t) }, []string{"cert", "import", name, "--chain", chainFile, "--key", keyFile}, true},
			{api.OpCertDelete, func(t *testing.T) {
				if !recorded() {
					writeKey(t)
					ok(t, "adm1", "cert", "import", name, "--chain", chainFile, "--key", keyFile, "--yes")
				}
			}, []string{"cert", "delete", name}, false},
		} {
			for _, point := range []string{"before", "after", "commit"} {
				t.Run(string(c.op)+"/"+point, func(t *testing.T) {
					committed := point != "before"
					c.setup(t)
					head := auditHead(t)
					if err := os.WriteFile(crashFile, []byte("ctl.plan:"+point), 0o644); err != nil {
						t.Fatal(err)
					}
					r := as("adm1", append(c.run, "--yes")...)
					_ = os.Remove(crashFile)
					if r.Code == 0 {
						t.Fatalf("%s succeeded although the control service died at ctl.plan:%s: %s", c.op, point, r)
					}
					ctlRestart(t)
					checkSettled(t, settledResult(t, head, func(d api.DecisionRecord) bool {
						return d.Op == string(c.op) && d.Account == "adm1"
					}), committed)
					// committed: the operation's outcome; otherwise as before it
					want := c.present == committed
					if recorded() != want || exists(dir+"/key.cred") != want {
						t.Fatalf("record %v, files %v, want %v", recorded(), exists(dir+"/key.cred"), want)
					}
				})
			}
		}
	})
}

// cert.channel.revoke keeps its event as the pending change of its plan:
// the control service dies at each ctl.plan point and, restarted, settles the
// request: committed, the CTL link has a new certificate and
// cert.channel_revoked names both; rolled back, the old certificate stays
// and no event is written.
func TestCR_CTLLinkRevokeCrash(t *testing.T) {
	withCrashCTL(t, func() {
		for _, point := range []string{"before", "after", "commit"} {
			t.Run("cert.channel.revoke/"+point, func(t *testing.T) {
				committed := point != "before"
				from := linkSerial(api.ChannelCTL)
				head := auditHead(t)
				if err := os.WriteFile(crashFile, []byte("ctl.plan:"+point), 0o644); err != nil {
					t.Fatal(err)
				}
				r := as("adm1", "cert", "channel", "revoke", "ctl", "--serial", from, "--reason", "crash "+point, "--yes")
				_ = os.Remove(crashFile)
				if r.Code == 0 {
					t.Fatalf("cert.channel.revoke succeeded although the control service died at ctl.plan:%s: %s", point, r)
				}
				ctlRestart(t)
				checkSettled(t, settledResult(t, head, func(d api.DecisionRecord) bool {
					return d.Op == string(api.OpCertChannelRevoke) && d.Account == "adm1"
				}), committed)
				if changed := linkSerial(api.ChannelCTL) != from; changed != committed {
					t.Fatalf("ctl link certificate changed=%v, committed=%v", changed, committed)
				}
				evs := decode[[]api.Event](t, ok(t, "adm1", "events", "-n", "1000"))
				found := false
				for _, ev := range evs {
					var d api.CertRevoked
					if ev.Kind == api.EventCertChannelRevoked && json.Unmarshal([]byte(ev.Data), &d) == nil && d.Serial == from {
						found = d.NewSerial == linkSerial(api.ChannelCTL) && d.Reason == "crash "+point
					}
				}
				if found != committed {
					t.Fatalf("cert.channel_revoked for %s found=%v, committed=%v", from, found, committed)
				}
			})
		}
	})
}
