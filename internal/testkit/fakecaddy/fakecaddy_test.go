package fakecaddy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// selfSigned writes a self-signed pair for host into dir; it returns the
// paths and the leaf's DER.
func selfSigned(t *testing.T, dir, host string) (crt, key string, der []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ = x509.CreateCertificate(nil, tmpl, tmpl, k.Public(), k)
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	crt, key = filepath.Join(dir, host+".crt"), filepath.Join(dir, host+".key")
	_ = os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600)
	return crt, key, der
}

// A load whose tls line names readable files serves the site over TLS
// with that certificate (by SNI); one naming a missing file is refused
// with 500 and the running configuration stays.
func TestLoadServesTLS(t *testing.T) {
	dir := t.TempDir()
	a, err := Serve(filepath.Join(dir, "admin.sock"), "", Options{TLSAddr: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	load := func(conf string) int {
		resp, err := client(a.Socket).Post("http://caddy/load", "text/caddyfile", strings.NewReader(conf))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	crt, key, der := selfSigned(t, dir, "a.example.org")
	good := "{\n\tadmin unix/" + a.Socket + "\n}\n\nhttps://a.example.org {\n\ttls " + crt + " " + key + "\n\treverse_proxy 127.0.0.1:1\n}\n"
	if code := load(good); code != http.StatusOK {
		t.Fatalf("load: %d", code)
	}
	conn, err := tls.Dial("tcp", a.ServedTLS(), &tls.Config{ServerName: "a.example.org", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	got := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw)
	conn.Close()
	if got != sha256.Sum256(der) {
		t.Fatal("served another certificate")
	}
	if _, err := tls.Dial("tcp", a.ServedTLS(), &tls.Config{ServerName: "other.example.org", InsecureSkipVerify: true}); err == nil {
		t.Fatal("a host without a site got a certificate")
	}
	missing := strings.ReplaceAll(good, key, filepath.Join(dir, "gone.key"))
	if code := load(missing); code != http.StatusInternalServerError {
		t.Fatalf("load naming a missing key: %d", code)
	}
	if cur, _ := Running(a.Socket); cur != string(Adapt(good)) {
		t.Fatalf("running %s after the refused load", cur)
	}
}
