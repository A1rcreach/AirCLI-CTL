//go:build harness

package acceptance

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// crt is the site certificate the cert.* crash frames change directly in
// the daemon (no CTL record).
const (
	crt    = "crt"
	crtDir = root + "/.system/state/certs/" + crt
)

var (
	// crashSiteKey is the PEM key the cert-import frame seals.
	crashSiteKey []byte
	// crashSiteChain is the chain the cert-install frame installs.
	crashSiteChain string
)

func siteStep(intent api.Intent, expect string, payload any) api.Step {
	s := hostStep(intent, crt, payload)
	s.Expect = expect
	return s
}

// siteReset removes crt's files through a setup plan, then stages a
// generated key when staged is set.
func siteReset(t *testing.T, staged bool) {
	t.Helper()
	if exists(crtDir) {
		rawOK(t, rawPlan("setup", crt, siteStep(api.IntentCertRemove, "", nil)))
	}
	if staged {
		rawOK(t, rawPlan("setup", crt, siteStep(api.IntentCertKeyGenerate, "", api.CertKeyGenerate{Domains: []string{"crt.example.org"}})))
	}
}

// siteChainFor signs the staged request of crt with a throwaway CA.
func siteChainFor(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(crtDir + "/next.csr")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(raw)
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "crash ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(nil, tmpl, tmpl, ca.Public(), ca)
	caCert, _ := x509.ParseCertificate(caDER)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: csr.DNSNames, NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter}
	der, err := x509.CreateCertificate(nil, leaf, caCert, csr.PublicKey, ca)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func siteChainDigest() string {
	raw, err := os.ReadFile(crtDir + "/chain.pem")
	if err != nil {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func siteGenerateFrame(state string) string {
	return rawPlan(state, crt, siteStep(api.IntentCertKeyGenerate, "", api.CertKeyGenerate{Domains: []string{"crt.example.org"}}))
}

func siteImportFrame(state string) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	crashSiteKey = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	b, _ := json.Marshal(api.CertKeyImport{Key: crashSiteKey})
	return rawPlan(state, crt, api.Step{Intent: api.IntentCertKeyImport, Target: crt, Payload: b})
}

func siteInstallFrame(state string) string {
	return rawPlan(state, crt, siteStep(api.IntentCertInstall, siteChainDigest(), api.CertInstall{Chain: crashSiteChain}))
}

func siteRemoveFrame(state string) string {
	return rawPlan(state, crt, siteStep(api.IntentCertRemove, "", nil))
}

// siteCrashCases: each cert.* intent changes crt's files exactly when its
// plan committed; an imported key is nowhere in plaintext
// (TestCertPrivateKeyNeverStored's machine half).
func siteCrashCases() []crashCase {
	return []crashCase{
		{api.OpPlanApply, func(t *testing.T) { siteReset(t, false) }, []string{"%raw", "cert-generate"}, func(t *testing.T, c bool) {
			if exists(crtDir+"/next.cred") != c || exists(crtDir+"/next.csr") != c {
				t.Errorf("staged key present=%v, committed=%v", exists(crtDir+"/next.cred"), c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) { siteReset(t, false) }, []string{"%raw", "cert-import"}, func(t *testing.T, c bool) {
			if exists(crtDir+"/next.cred") != c {
				t.Errorf("imported key present=%v, committed=%v", !c, c)
			}
			if l := scanBytes(t, crashSiteKey, nil); len(l) > 0 {
				t.Errorf("imported key found in %v", l)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) { siteReset(t, true); crashSiteChain = siteChainFor(t) }, []string{"%raw", "cert-install"}, func(t *testing.T, c bool) {
			if exists(crtDir+"/chain.pem") != c || exists(crtDir+"/key.cred") != c || exists(crtDir+"/next.cred") == c {
				t.Errorf("installed=%v, committed=%v", exists(crtDir+"/chain.pem"), c)
			}
		}},
		{api.OpPlanApply, func(t *testing.T) { siteReset(t, true) }, []string{"%raw", "cert-remove"}, func(t *testing.T, c bool) {
			if exists(crtDir) == c {
				t.Errorf("certificate directory present=%v, committed=%v", c, c)
			}
		}},
	}
}
