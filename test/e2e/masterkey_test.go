package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"os"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// TestCTLDBHoldsNoPlaintextPrivateKey: after keys of every algorithm were
// made (and one rotated), the signing keys' private halves, opened with the master
// key, appear nowhere in ctl.db, its WAL or shared memory.
func TestCTLDBHoldsNoPlaintextPrivateKey(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	for _, alg := range []string{"EdDSA", "RS256", "EdDSA"} {
		w.Must("root", api.OpSSOOIDCKeyRotate, api.OIDCKeyRotateParams{Alg: alg}, nil)
	}
	var keys []ctlport.SSOOIDCKey
	if err := w.CTLDB.Read(context.Background(), func(tx ctlport.Tx) (err error) { keys, err = tx.ListSSOOIDCKeys(); return }); err != nil {
		t.Fatal(err)
	}
	if len(keys) < 3 {
		t.Fatalf("%d keys", len(keys))
	}
	var files [][]byte
	matches, _ := filepath.Glob(w.CTLDBPath + "*")
	for _, f := range matches {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, b)
	}
	for _, k := range keys {
		der, err := w.MasterKey.Open(ctlport.Binding{Table: "sso_oidc_keys", Row: k.ID, Purpose: k.Alg}, k.Sealed)
		if err != nil {
			t.Fatalf("key %s does not open with the master key: %v", k.ID, err)
		}
		secret := privateScalar(t, der)
		for i, f := range files {
			if bytes.Contains(f, der) || bytes.Contains(f, secret) {
				t.Errorf("%s holds the private key %s (%s) in the clear", matches[i], k.ID, k.Alg)
			}
		}
	}
}

// privateScalar is the secret part of a PKCS #8 key: the Ed25519 seed,
// the ECDSA scalar or the RSA private exponent.
func privateScalar(t *testing.T, der []byte) []byte {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	switch k := k.(type) {
	case ed25519.PrivateKey:
		return k.Seed()
	case *ecdsa.PrivateKey:
		b, err := k.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		return b
	case *rsa.PrivateKey:
		return k.D.Bytes()
	}
	t.Fatalf("unexpected key %T", k)
	return nil
}
