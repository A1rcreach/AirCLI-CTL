//go:build harness

package acceptance

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

// CR-GATEWAY (CTL side): the control service dies in the middle of
// gateway.apply, after the host agent placed the new certificate and before
// the gateway loaded it (ctl.gateway:placed), or after the load and its
// health check and before ctl.db recorded the result (ctl.gateway:loaded).
// The request is settled as interrupted; once the service is back its
// placement loop converges on what ctl.db records as applied: the
// gateway serves the old certificate again and only its placed files are
// left. A later apply then goes through.
func TestCR_CTLGatewayConverges(t *testing.T) {
	const host = "crgw.example.org"
	ctx := context.Background()
	m := units(t)
	ctlUp := func() {
		_ = m.ResetFailed(ctx, ctlServiceUnit)
		if _, err := m.Restart(ctx, ctlServiceUnit); err != nil {
			t.Fatal(err)
		}
		if !ctlAnswers() {
			t.Fatal("the control service did not come back")
		}
	}
	must("install", "-m", "0755", filepath.Join(binDir, "airctl-crash"), ctlServiceBin)
	ctlUp()
	defer func() {
		_ = os.Remove(crashFile)
		must("install", "-m", "0755", filepath.Join(binDir, "airctl"), ctlServiceBin)
		ctlUp()
	}()

	a := crgwImport(t, "crgwa", host)
	b := crgwImport(t, "crgwb", host)
	ok(t, "adm1", "gateway", "site", "set", "crgw", "--host", host, "--cert", "crgwa", "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
	crgwServes(t, "crgwa", a)
	ok(t, "adm1", "gateway", "site", "set", "crgw", "--host", host, "--cert", "crgwb", "--route", "/=console", "--yes")
	// the re-placement a certificate import triggers has run (debounce 1s)
	time.Sleep(3 * time.Second)

	for _, point := range []string{"placed", "loaded"} {
		t.Run(point, func(t *testing.T) {
			if err := os.WriteFile(crashFile, []byte("ctl.gateway:"+point), 0o644); err != nil {
				t.Fatal(err)
			}
			r := as("adm1", "gateway", "apply", "--yes")
			_ = os.Remove(crashFile)
			if r.Code == 0 {
				t.Fatalf("gateway apply succeeded although the control service died at ctl.gateway:%s: %s", point, r)
			}
			ctlUp()
			if code := crgwSettled(t); code != string(api.CodeInterrupted) {
				t.Fatalf("the interrupted gateway.apply settled as %q", code)
			}
			crgwServes(t, "crgwa", a)
		})
	}

	ok(t, "adm1", "gateway", "apply", "--yes")
	crgwServes(t, "crgwb", b)
	ok(t, "adm1", "gateway", "site", "delete", "crgw", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
	ok(t, "adm1", "cert", "delete", "crgwa", "--yes")
	ok(t, "adm1", "cert", "delete", "crgwb", "--yes")
	if l, _ := os.ReadDir(gwPlaced); len(l) != 0 {
		t.Fatalf("placed files left after the site went: %v", l)
	}
}

// crgwImport imports a fresh self-signed certificate for host as name
// and returns its leaf DER.
func crgwImport(t *testing.T, name, host string) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, _ := x509.CreateCertificate(nil, tmpl, tmpl, k.Public(), k)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	uid, err := sh("id", "-u", "adm1")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(uid))
	dir := t.TempDir()
	keyFile, chainFile := filepath.Join(dir, name+".key"), filepath.Join(dir, name+".pem")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(keyFile)
	defer os.Remove(chainFile)
	if err := os.WriteFile(chainFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(keyFile, n, -1)
	ok(t, "adm1", "cert", "import", name, "--chain", chainFile, "--key", keyFile, "--yes")
	return der
}

// crgwServes waits up to 20 s for the gateway to serve leaf for the
// crgw site with only cert's two placed files left.
func crgwServes(t *testing.T, cert string, leaf []byte) {
	t.Helper()
	var got string
	for i := 0; i < 100; i++ {
		var names []string
		l, _ := os.ReadDir(gwPlaced)
		for _, e := range l {
			names = append(names, e.Name())
		}
		files := len(names) == 2 && strings.HasPrefix(names[0], cert+"-") && strings.HasPrefix(names[1], cert+"-")
		served := false
		if c, err := tls.Dial("tcp", fakecaddy.TLSAddr, &tls.Config{ServerName: "crgw.example.org", InsecureSkipVerify: true}); err == nil {
			p := c.ConnectionState().PeerCertificates
			c.Close()
			served = len(p) > 0 && sha256.Sum256(p[0].Raw) == sha256.Sum256(leaf)
		}
		if files && served {
			return
		}
		got = strings.Join(names, " ") + " served=" + strconv.FormatBool(served)
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("the gateway did not converge on %s: placed %s", cert, got)
}

// crgwSettled waits for the result record of adm1's last gateway.apply
// and returns its code ("" for ok).
func crgwSettled(t *testing.T) string {
	t.Helper()
	for i := 0; i < 50; i++ {
		recs := authzRecords(t, "adm1", 500)
		req := ""
		for _, d := range recs {
			if d.Op == "gateway.apply" && d.Account == "adm1" && d.Phase == "intent" {
				req = d.RequestID
			}
		}
		for _, d := range recs {
			if req != "" && d.RequestID == req && d.Phase == "result" {
				return d.Code
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("the interrupted gateway.apply was not settled")
	return ""
}
