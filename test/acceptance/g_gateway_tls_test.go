//go:build harness

package acceptance

import (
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

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

// G-TLS: an imported self-signed certificate on a site, applied: the
// control service has the host agent place its key and chain under the placement
// root and loads the sites through the admin API; the gateway (fakecaddy, run as
// the gateway account) reads those files and serves the site over TLS
// with exactly that certificate (its SHA-256 fingerprint). The site and
// the certificate go again at the end, and the placed files with them.
func TestG_GatewayServesImportedCertificate(t *testing.T) {
	const host = "tlsh.example.org"
	der := importSelfSigned(t, "tlsh", host)
	ok(t, "adm1", "gateway", "site", "set", "tlsh", "--host", host, "--cert", "tlsh", "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
	certs := gwPlaced
	if l, _ := os.ReadDir(certs); len(l) != 2 {
		t.Fatalf("placed %v", l)
	}

	conn, err := tls.Dial("tcp", fakecaddy.TLSAddr, &tls.Config{ServerName: host, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	peer := conn.ConnectionState().PeerCertificates
	conn.Close()
	if len(peer) == 0 || sha256.Sum256(peer[0].Raw) != sha256.Sum256(der) {
		t.Fatal("the gateway serves another certificate than the imported one")
	}

	ok(t, "adm1", "gateway", "site", "delete", "tlsh", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
	ok(t, "adm1", "cert", "delete", "tlsh", "--yes")
	if l, _ := os.ReadDir(certs); len(l) != 0 {
		t.Fatalf("placed files left after the site went: %v", l)
	}
}

// importSelfSigned imports a fresh self-signed certificate for host as
// name (by adm1) and returns its DER.
func importSelfSigned(t *testing.T, name, host string) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, _ := x509.CreateCertificate(nil, tmpl, tmpl, k.Public(), k)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	uid, err := sh("id", "-u", "adm1")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(uid))
	dir := t.TempDir()
	keyFile, chainFile := filepath.Join(dir, "g-tls.key"), filepath.Join(dir, "g-tls.pem")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chainFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(keyFile, n, -1)
	ok(t, "adm1", "cert", "import", name, "--chain", chainFile, "--key", keyFile, "--yes")
	_ = os.Remove(keyFile)
	return der
}
