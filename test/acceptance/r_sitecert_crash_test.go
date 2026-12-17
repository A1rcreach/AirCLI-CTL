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
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// crt is the site certificate the cert.* crash frames change directly in
// the host agent (no CTL record).
const (
	crt    = "crt"
	crtDir = root + "/.airctl/secrets/certs/" + crt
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
		crashStagedKey, _ = ecdsa.GenerateKey(elliptic.P256(), nil)
		der, _ := x509.MarshalPKCS8PrivateKey(crashStagedKey)
		b, _ := json.Marshal(api.CertKeyImport{Key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})})
		rawOK(t, rawPlan("setup", crt, api.Step{Intent: api.IntentCertKeyImport, Target: crt, Payload: b}))
	}
}

// crashStagedKey is the key siteReset staged (its public half is what the
// install frame's chain certifies).
var crashStagedKey *ecdsa.PrivateKey

// siteChainFor certifies crashStagedKey with a throwaway CA.
func siteChainFor(t *testing.T) string {
	t.Helper()
	ca, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "crash ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(nil, tmpl, tmpl, ca.Public(), ca)
	caCert, _ := x509.ParseCertificate(caDER)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"crt.example.org"}, NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter}
	der, err := x509.CreateCertificate(nil, leaf, caCert, crashStagedKey.Public(), ca)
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
	return sha256hex.Sum(raw)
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

// crashPlaced is the target the cert-place and cert-prune frames use.
const crashPlaced = gwPlaced + "/crt-crash"

// placeSetup installs crt (a staged key and a chain certifying it) with
// the gateway running (its runtime directory holds the placement root)
// and nothing placed for it.
func placeSetup(t *testing.T) {
	t.Helper()
	siteReset(t, true)
	crashSiteChain = siteChainFor(t)
	rawOK(t, rawPlan("setup", crt, siteStep(api.IntentCertInstall, siteChainDigest(), api.CertInstall{Chain: crashSiteChain})))
	gatewayRunning(t)
	rawOK(t, pruneFrame("setup"))
}

func placeFrame(string) string {
	der, _ := x509.MarshalPKIXPublicKey(crashStagedKey.Public())
	sum := sha256.Sum256(der)
	b, _ := json.Marshal(map[string]any{"id": "1", "op": api.OpSystemCertPlace, "params": api.CertPlaceParams{Target: crashPlaced, Chain: crashSiteChain,
		Key: api.SealedKeyRef{Cert: crt, Fingerprint: hex.EncodeToString(sum[:])}}})
	return string(b)
}

func pruneFrame(string) string {
	b, _ := json.Marshal(map[string]any{"id": "1", "op": api.OpSystemCertPrune, "params": api.CertPruneParams{Keep: []string{}}})
	return string(b)
}

// placeCrashCases: system.cert.place and system.cert.prune are journaled;
// a crash at any point leaves the placed files as a whole operation does
// or did not: after a committed place both files are there (no .tmp
// left), after a committed prune none.
func placeCrashCases() []crashCase {
	placed := func() bool { return exists(crashPlaced+".crt") && exists(crashPlaced+".key") }
	return []crashCase{
		{api.OpSystemCertPlace, placeSetup, []string{"%raw", "cert-place"}, func(t *testing.T, c bool) {
			if c && !placed() {
				t.Errorf("committed place left %v/%v", exists(crashPlaced+".crt"), exists(crashPlaced+".key"))
			}
			if exists(crashPlaced+".crt.tmp") && c {
				t.Error("a committed place left a .tmp")
			}
		}},
		{api.OpSystemCertPrune, func(t *testing.T) { placeSetup(t); rawOK(t, placeFrame("setup")) }, []string{"%raw", "cert-prune"}, func(t *testing.T, c bool) {
			if c && (exists(crashPlaced+".crt") || exists(crashPlaced+".key")) {
				t.Error("a committed prune left the placed files")
			}
		}},
	}
}

// siteCrashCases: each cert.* intent changes crt's files exactly when its
// plan committed; an imported key is nowhere in plaintext
// (TestCertPrivateKeyNeverStored's machine half).
func siteCrashCases() []crashCase {
	return []crashCase{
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
