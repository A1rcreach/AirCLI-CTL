package e2e_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

func siteStep(intent api.Intent, name, expect string, payload any) api.Step {
	var b json.RawMessage
	if payload != nil {
		b, _ = json.Marshal(payload)
	}
	return api.Step{Intent: intent, Target: name, Expect: expect, Payload: b}
}

func sitePlan(key string, steps ...api.Step) api.Plan {
	return api.Plan{RequestID: "req-" + key, Key: key, Subject: "certs", Steps: steps}
}

// signFor issues a certificate for pub from a throwaway CA, as a PEM
// chain (leaf, CA).
func signFor(t *testing.T, pub any, domains []string) string {
	t.Helper()
	ca, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"}, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(4e9, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(nil, tmpl, tmpl, ca.Public(), ca)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: domains[0]}, DNSNames: domains, NotBefore: time.Unix(0, 0), NotAfter: time.Unix(4e9, 0)}
	der, err := x509.CreateCertificate(nil, leaf, caCert, pub, ca)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

func pemKey(k *ecdsa.PrivateKey) []byte {
	ec, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ec})
}

// The host agent's site certificate intents: import stages a given key;
// install makes it current with a chain that certifies it (and refuses
// one that does not, or a stale expect, leaving the files as they were);
// system.cert.keygen makes an order's key in memory only and an install
// with generated seals exactly that key; the plan as persisted carries no
// key; remove deletes the directory and a failed plan puts it back.
func TestSiteCertIntents(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	rd := func(p string) []byte { b, _, _ := w.Files.ReadFile(p, 1<<20); return b }
	const d = "/aircreach/.airctl/secrets/certs/www/"
	domains := []string{"www.example.org", "example.org"}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	p := sitePlan("ctl:site-1", siteStep(api.IntentCertKeyImport, "www", "", api.CertKeyImport{Key: pemKey(key)}))
	if !p.CarriesPlaintext() {
		t.Fatal("an import plan does not carry plaintext")
	}
	if r, _ := json.Marshal(p.Redacted()); strings.Contains(string(r), "LS0t") {
		t.Fatalf("redacted plan holds the key: %s", r)
	}
	if err := w.Daemon(api.OpPlanApply, p, nil); err != nil {
		t.Fatal(err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-2", siteStep(api.IntentCertInstall, "www", "", api.CertInstall{Chain: signFor(t, other.Public(), domains)})), nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("a chain for another key: %v", err)
	}
	if rd(d+"key.cred") != nil || rd(d+"next.cred") == nil {
		t.Fatal("a refused install changed the files")
	}
	chain := signFor(t, key.Public(), domains)
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-3", siteStep(api.IntentCertInstall, "www", "", api.CertInstall{Chain: chain})), nil); err != nil {
		t.Fatal(err)
	}
	got, _ := x509.ParsePKCS8PrivateKey(w.Creds.Decrypt(rd(d + "key.cred")))
	if string(rd(d+"chain.pem")) != chain || rd(d+"next.cred") != nil || !got.(*ecdsa.PrivateKey).Equal(key) {
		t.Fatal("install did not make the staged key current")
	}
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-4", siteStep(api.IntentCertInstall, "www", "", api.CertInstall{Chain: chain})), nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("install over a chain without expect: %v", err)
	}
	// an ACME order's key: made in memory, installed with generated
	var kg api.CertKeygenResult
	if err := w.Daemon(api.OpSystemCertKeygen, api.CertKeygenParams{Name: "www", Domains: domains}, &kg); err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode([]byte(kg.CSR))
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || strings.Join(csr.DNSNames, ",") != strings.Join(domains, ",") {
		t.Fatalf("request %+v %v", csr, err)
	}
	for f := range w.Files.M {
		if strings.HasPrefix(f, d) && !strings.HasSuffix(f, "key.cred") && !strings.HasSuffix(f, "key.pub") && !strings.HasSuffix(f, "chain.pem") && f+"/" != d {
			t.Fatalf("keygen wrote %s", f)
		}
	}
	gen := signFor(t, csr.PublicKey, domains)
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-5", siteStep(api.IntentCertInstall, "www", sha256hex.Sum([]byte(chain)), api.CertInstall{Chain: gen, Handle: kg.Handle})), nil); err != nil {
		t.Fatal(err)
	}
	got, _ = x509.ParsePKCS8PrivateKey(w.Creds.Decrypt(rd(d + "key.cred")))
	if !got.(*ecdsa.PrivateKey).Public().(*ecdsa.PublicKey).Equal(csr.PublicKey) || string(rd(d+"chain.pem")) != gen {
		t.Fatal("the generated key is not the current one")
	}
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-6", siteStep(api.IntentCertInstall, "www", sha256hex.Sum([]byte(gen)), api.CertInstall{Chain: gen, Handle: kg.Handle})), nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("a second install of the same generated key: %v", err)
	}
	for i, bad := range []api.Step{
		siteStep(api.IntentCertKeyImport, "Www", "", api.CertKeyImport{Key: pemKey(key)}),
		siteStep(api.IntentCertKeyImport, "www", "x", api.CertKeyImport{Key: pemKey(key)}),
		siteStep(api.IntentCertKeyImport, "www", "", api.CertKeyImport{Key: []byte("not a key")}),
		siteStep(api.IntentCertInstall, "www", "", api.CertInstall{Chain: "junk"}),
	} {
		if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-bad-"+string(rune('a'+i)), bad), nil); world.Code(err) != api.CodeInvalid {
			t.Errorf("%d: %v", i, err)
		}
	}
	if err := w.Daemon(api.OpSystemCertKeygen, api.CertKeygenParams{Name: "www", Domains: []string{"no spaces.org"}}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("keygen for a bad name: %v", err)
	}
	// a failing plan after the removal puts the directory and files back
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-rb", siteStep(api.IntentCertRemove, "www", "", nil), siteStep(api.IntentCertRemove, "www", "", nil)), nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("second removal: %v", err)
	}
	if rd(d+"key.cred") == nil || rd(d+"chain.pem") == nil {
		t.Fatal("rollback of a removal lost the files")
	}
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-7", siteStep(api.IntentCertRemove, "www", "", nil)), nil); err != nil {
		t.Fatal(err)
	}
	for f := range w.Files.M {
		if strings.HasPrefix(f, d) || f+"/" == d {
			t.Fatalf("remove left %s", f)
		}
	}
}
