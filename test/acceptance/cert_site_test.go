//go:build harness

package acceptance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// CERT-IMPORT: an administrator (only) imports and deletes a site certificate with the CLI;
// the key travels CLI → control service → daemon over unix sockets and ends
// only in the host agent's sealed file (the plaintext is nowhere on disk, in
// the journal or in the output: TestCertPrivateKeyNeverStored's machine
// half); the record lists the leaf's names; delete removes the files.
func TestCERT_ImportListDelete(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	ca, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "harness ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(nil, tmpl, tmpl, ca.Public(), ca)
	caCert, _ := x509.ParseCertificate(caDER)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"tls.example.org"}, NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter}
	leafDER, _ := x509.CreateCertificate(nil, leaf, caCert, k.Public(), ca)
	chain := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))

	uid, err := sh("id", "-u", "adm1")
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(uid))
	dir := t.TempDir()
	keyFile, chainFile := filepath.Join(dir, "cert-import.key"), filepath.Join(dir, "cert-import.pem")
	if err := os.WriteFile(keyFile, key, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chainFile, []byte(chain), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(keyFile, n, -1)
	out := ok(t, "adm1", "cert", "import", "tlsc", "--chain", chainFile, "--key", keyFile, "--yes")
	_ = os.Remove(keyFile)
	if l := scanBytes(t, key, []string{out.Out}); len(l) > 0 {
		t.Errorf("the private key found in %v", l)
	}
	if l := scanBytes(t, der, nil); len(l) > 0 {
		t.Errorf("the private key (DER) found in %v", l)
	}
	if !exists(root+"/.airctl/secrets/certs/tlsc/key.cred") || readFile(t, root+"/.airctl/secrets/certs/tlsc/chain.pem") != chain {
		t.Fatal("the host agent has no sealed key and chain")
	}
	l := decode[api.CertListResult](t, ok(t, "bob", "cert", "list"))
	if len(l.Certs) != 1 || l.Certs[0].Name != "tlsc" || l.Certs[0].Domains[0] != "tls.example.org" {
		t.Fatalf("list %+v", l)
	}
	deny(t, api.CodeDenied, "bob", "cert", "delete", "tlsc", "--yes")
	ok(t, "adm1", "cert", "delete", "tlsc", "--yes")
	if exists(root + "/.airctl/secrets/certs/tlsc") {
		t.Fatal("delete left the host agent's files")
	}
}
