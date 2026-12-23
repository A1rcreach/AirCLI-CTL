package e2e_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// Site certificates through the control service: only an administrator
// imports; the key reaches the host agent's sealed file and nowhere in
// ctl.db, the record holds the leaf's names and validity; a gateway site
// may name only a known certificate, and a certificate a site names is
// not deleted (TestCertPrivateKeyNeverStored's CTL half).
func TestCertImportListDelete(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	chain := signFor(t, k.Public(), []string{"site.example.org"})
	p := api.CertImportParams{Name: "site", Chain: chain, Key: key}
	if err := w.As("bob", api.OpCertImport, p, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob imported: %v", err)
	}
	if err := w.As("alice", api.OpCertImport, api.CertImportParams{Name: "site", Chain: chain}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("import without a key: %v", err)
	}
	var res api.CertResult
	w.Must("alice", api.OpCertImport, p, &res)
	if res.OpID == "" || res.Cert.Source != "import" || res.Cert.Kind != "ecdsa-p256" || strings.Join(res.Cert.Domains, ",") != "site.example.org" || res.Cert.Issuer != "test ca" || len(res.Cert.Fingerprint) != 64 {
		t.Fatalf("imported %+v", res)
	}
	got, _, _ := w.Files.ReadFile("/aircreach/.airctl/secrets/certs/site/key.cred", 1<<20)
	if pk, err := x509.ParsePKCS8PrivateKey(w.Creds.Decrypt(got)); err != nil || !pk.(*ecdsa.PrivateKey).Equal(k) {
		t.Fatalf("sealed key %v", err)
	}
	for _, v := range [][]byte{key, der} {
		if l := leaks(t, w, v, nil); len(l) > 0 {
			t.Fatalf("the private key is stored in %v", l)
		}
	}
	// a second import replaces key and chain (expect: the stored chain)
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	der2, _ := x509.MarshalPKCS8PrivateKey(k2)
	w.Must("alice", api.OpCertImport, api.CertImportParams{Name: "site", Chain: signFor(t, k2.Public(), []string{"site.example.org"}), Key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der2})}, nil)
	var list api.CertListResult
	w.Must("bob", api.OpCertList, api.Empty{}, &list)
	if len(list.Certs) != 1 || list.Certs[0].Chain != "" || list.Certs[0].Kind == "" || list.Certs[0].Kind == "unknown" {
		t.Fatalf("list %+v", list)
	}
	var show api.SiteCert
	w.Must("bob", api.OpCertShow, api.NameParams{Name: "site"}, &show)
	if !strings.Contains(show.Chain, "BEGIN CERTIFICATE") {
		t.Fatalf("show %+v", show)
	}
	site := func(cert string) api.GatewaySiteSetParams {
		return api.GatewaySiteSetParams{Site: api.GatewaySite{Name: "s1", Hosts: []string{"site.example.org"}, Cert: cert, Routes: []api.GatewayRoute{{Path: "/", Upstream: "console"}}}}
	}
	if err := w.As("alice", api.OpGatewaySiteSet, site("nope"), nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("site naming an unknown certificate: %v", err)
	}
	w.Must("alice", api.OpGatewaySiteSet, site("site"), nil)
	if err := w.As("alice", api.OpCertDelete, api.NameParams{Name: "site"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("delete of a used certificate: %v", err)
	}
	w.Must("alice", api.OpGatewaySiteDelete, api.NameParams{Name: "s1"}, nil)
	w.Must("alice", api.OpCertDelete, api.NameParams{Name: "site"}, nil)
	if w.Files.M["/aircreach/.airctl/secrets/certs/site"] != nil {
		t.Fatal("delete left the host agent's files")
	}
	if err := w.As("bob", api.OpCertShow, api.NameParams{Name: "site"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("show after delete: %v", err)
	}
}
