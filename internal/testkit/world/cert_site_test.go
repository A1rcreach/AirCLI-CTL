package world

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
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

// The daemon's site certificate intents: generate seals a P-256 key and
// leaves only its request readable; install makes it current with a
// chain that certifies it (and refuses one that does not, or a stale
// expect, leaving the files as they were); import seals a given key; the
// plan as persisted carries no key; remove deletes the directory.
func TestSiteCertIntents(t *testing.T) {
	w := New(t)
	rd := func(p string) []byte { b, _, _ := w.Files.ReadFile(p, 1<<20); return b }
	const d = "/aircreach/.system/state/certs/www/"
	domains := []string{"www.example.org", "example.org"}
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-1", siteStep(api.IntentCertKeyGenerate, "www", "", api.CertKeyGenerate{Domains: domains})), nil); err != nil {
		t.Fatal(err)
	}
	der := w.Creds.Decrypt(rd(d + "next.cred"))
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatal(err)
	}
	key := k.(*ecdsa.PrivateKey)
	b, _ := pem.Decode(rd(d + "next.csr"))
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || strings.Join(csr.DNSNames, ",") != strings.Join(domains, ",") || !csr.PublicKey.(*ecdsa.PublicKey).Equal(key.Public()) {
		t.Fatalf("request %+v %v", csr, err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-2", siteStep(api.IntentCertInstall, "www", "", api.CertInstall{Chain: signFor(t, other.Public(), domains)})), nil); Code(err) != api.CodeInvalid {
		t.Fatalf("a chain for another key: %v", err)
	}
	if w.Files.M[d+"key.cred"] != nil || w.Files.M[d+"next.cred"] == nil {
		t.Fatal("a refused install changed the files")
	}
	chain := signFor(t, key.Public(), domains)
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-3", siteStep(api.IntentCertInstall, "www", "", api.CertInstall{Chain: chain})), nil); err != nil {
		t.Fatal(err)
	}
	if string(rd(d+"chain.pem")) != chain || w.Files.M[d+"next.cred"] != nil || w.Files.M[d+"next.csr"] != nil || w.Files.M[d+"key.cred"] == nil {
		t.Fatal("install did not make the staged key current")
	}
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-4", siteStep(api.IntentCertInstall, "www", "", api.CertInstall{Chain: chain})), nil); Code(err) != api.CodeConflict {
		t.Fatalf("install over a chain without expect: %v", err)
	}
	// import: a given key, staged next to the current one
	imp, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	ec, _ := x509.MarshalECPrivateKey(imp)
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ec})
	p := sitePlan("ctl:site-5", siteStep(api.IntentCertKeyImport, "www", "", api.CertKeyImport{Key: pemKey}),
		siteStep(api.IntentCertInstall, "www", machine.Digest([]byte(chain)), api.CertInstall{Chain: signFor(t, imp.Public(), domains)}))
	if !p.CarriesPlaintext() {
		t.Fatal("an import plan does not carry plaintext")
	}
	if r, _ := json.Marshal(p.Redacted()); strings.Contains(string(r), string(pemKey[40:80])) || strings.Contains(string(r), "LS0t") {
		t.Fatalf("redacted plan holds the key: %s", r)
	}
	if err := w.Daemon(api.OpPlanApply, p, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := x509.ParsePKCS8PrivateKey(w.Creds.Decrypt(rd(d + "key.cred")))
	if !got.(*ecdsa.PrivateKey).Equal(imp) {
		t.Fatal("the imported key is not the current one")
	}
	for i, bad := range []api.Step{
		siteStep(api.IntentCertKeyGenerate, "Www", "", api.CertKeyGenerate{Domains: domains}),
		siteStep(api.IntentCertKeyGenerate, "www", "", api.CertKeyGenerate{Domains: []string{"no spaces.org"}}),
		siteStep(api.IntentCertKeyGenerate, "www", "x", api.CertKeyGenerate{Domains: domains}),
		siteStep(api.IntentCertKeyImport, "www", "", api.CertKeyImport{Key: []byte("not a key")}),
		siteStep(api.IntentCertInstall, "www", "", api.CertInstall{Chain: "junk"}),
	} {
		if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-bad-"+string(rune('a'+i)), bad), nil); Code(err) != api.CodeUnsafe {
			t.Errorf("%d: %v", i, err)
		}
	}
	// a failing plan after the removal puts the directory and files back
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-rb", siteStep(api.IntentCertRemove, "www", "", nil), siteStep(api.IntentCertRemove, "www", "", nil)), nil); Code(err) != api.CodeNotFound {
		t.Fatalf("second removal: %v", err)
	}
	if rd(d+"key.cred") == nil || rd(d+"chain.pem") == nil {
		t.Fatal("rollback of a removal lost the files")
	}
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:site-6", siteStep(api.IntentCertRemove, "www", "", nil)), nil); err != nil {
		t.Fatal(err)
	}
	for f := range w.Files.M {
		if strings.HasPrefix(f, d) || f+"/" == d {
			t.Fatalf("remove left %s", f)
		}
	}
}
