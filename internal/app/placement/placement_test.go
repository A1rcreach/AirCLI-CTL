package placement

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

const root = "/run/gw/certs"

// directory knows the placement account gw (990:991).
type directory struct{ spi.Directory }

func (directory) User(name string) (spi.User, error) {
	if name != "gw" {
		return spi.User{}, fault.User(fault.NotFound, "err.detail.cert.no_user", nil, "no user %s", name)
	}
	return spi.User{Name: name, UID: 990, GID: 991}, nil
}

type keys map[SealedKeyRef][]byte

func (k keys) Sealed(ref SealedKeyRef) ([]byte, error) {
	if c, ok := k[ref]; ok {
		return c, nil
	}
	return nil, fault.User(fault.NotFound, "err.detail.cert.no_sealed_key", map[string]string{"key": fmt.Sprint(ref.Fingerprint)}, "no sealed key %s", ref.Fingerprint)
}

// material makes a key, its sealed form and a self-signed chain.
func material(t *testing.T, creds *hostfake.Creds) (CertMaterial, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "a.test"},
		DNSNames: []string{"a.test"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "a.test"}}, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := x509.MarshalPKCS8PrivateKey(k)
	cipher, _ := creds.Encrypt(context.Background(), pk)
	pub, _ := x509.MarshalPKIXPublicKey(k.Public())
	return CertMaterial{Chain: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), Key: SealedKeyRef{Cert: "site", Fingerprint: sha256hex.Sum(pub)}}, cipher
}

func setup(t *testing.T) (*Placer, *hostfake.Files, CertMaterial) {
	fs := hostfake.NewFiles("/run/gw")
	creds := &hostfake.Creds{}
	m, cipher := material(t, creds)
	return &Placer{Root: root, User: "gw", Directory: directory{}, Files: fs, Creds: creds, Keys: keys{m.Key: cipher}}, fs, m
}

func TestPlaceWritesBothFilesAtomically(t *testing.T) {
	p, fs, m := setup(t)
	// a .tmp left by a crash is replaced, never appended to
	if err := fs.EnsureDir(root, 0o700, 990, 991); err != nil {
		t.Fatal(err)
	}
	got, err := p.Place(context.Background(), root+"/site-1", m)
	if err != nil {
		t.Fatal(err)
	}
	genName := "site-1.gen-" + got.Fingerprint[:12]
	wantChain := root + "/" + genName + "/tls.crt"
	wantKey := root + "/" + genName + "/tls.key"
	if got.Chain != wantChain || got.Key != wantKey || len(got.Fingerprint) != 64 {
		t.Fatalf("placed %+v", got)
	}
	for _, f := range []string{got.Chain, got.Key} {
		b, st, err := fs.ReadFile(f, 1<<20)
		if err != nil || st.Mode != 0o600 || st.UID != 990 || st.GID != 991 || len(b) == 0 {
			t.Fatalf("%s: %v mode %o owner %d:%d", f, err, st.Mode, st.UID, st.GID)
		}
	}
	names, _ := fs.List(root)
	if !slices.Equal(names, []string{genName}) {
		t.Fatalf("root holds %v, want [%s] (no .tmp may remain)", names, genName)
	}
	st, _ := fs.Stat(root)
	if st.Mode != 0o700 || st.UID != 990 {
		t.Fatalf("root mode %o owner %d", st.Mode, st.UID)
	}
}

func TestPlaceRefusesTargetsOutsideTheRoot(t *testing.T) {
	p, _, m := setup(t)
	for _, target := range []string{"/etc/shadow", root + "/../x", root + "/a/b", root + "/.hidden", "run/gw/certs/x", root, root + "/x/"} {
		if _, err := p.Place(context.Background(), target, m); fault.KindOf(err) != fault.Invalid {
			t.Errorf("%q: %v, want Invalid", target, err)
		}
	}
}

func TestPlaceRefusesAKeyTheChainDoesNotCertify(t *testing.T) {
	p, fs, m := setup(t)
	other, _ := material(t, &hostfake.Creds{})
	m.Key.Fingerprint = other.Key.Fingerprint
	if _, err := p.Place(context.Background(), root+"/site-1", m); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("%v, want Invalid", err)
	}
	if ok, _ := fs.Exists(root); ok {
		t.Fatal("nothing may be written for refused material")
	}
}

func TestPlaceNeedsThePlacementAccount(t *testing.T) {
	p, fs, m := setup(t)
	p.User = "nobody-here"
	if _, err := p.Place(context.Background(), root+"/site-1", m); fault.KindOf(err) != fault.SafetyCheck {
		t.Fatalf("%v, want Unsafe", err)
	}
	if ok, _ := fs.Exists(root); ok {
		t.Fatal("nothing may be written without the account")
	}
}

func TestPlaceWithoutTheRootsParentFails(t *testing.T) {
	p, _, m := setup(t)
	p.Root = "/run/stopped/certs"
	if _, err := p.Place(context.Background(), "/run/stopped/certs/site-1", m); fault.KindOf(err) != fault.NotFound {
		t.Fatalf("%v, want NotFound", err)
	}
}

func TestPruneKeepsOnlyTheNamedGenerationDirs(t *testing.T) {
	p, fs, m := setup(t)
	got1, err := p.Place(context.Background(), root+"/site-1", m)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := p.Place(context.Background(), root+"/site-2", m)
	if err != nil {
		t.Fatal(err)
	}
	_ = fs.WriteFile(got1.Dir+".tmp", []byte("x"), 0o600, 0, 0)
	_ = fs.WriteFile(root+"/notes.txt", []byte("x"), 0o600, 0, 0)
	removed, err := p.Prune(context.Background(), []string{got1.Dir})
	if err != nil {
		t.Fatal(err)
	}
	wantRemoved := []string{got1.Dir + ".tmp", got2.Dir}
	if !slices.Equal(removed, wantRemoved) {
		t.Fatalf("removed %v, want %v", removed, wantRemoved)
	}
	if _, err := p.Prune(context.Background(), []string{"/etc/x"}); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("keep outside the root: %v", err)
	}
	if _, err := p.Prune(context.Background(), []string{root + "/site-1"}); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("bare target without generation suffix must be rejected: %v", err)
	}
	p.Root = "/run/stopped/certs"
	if removed, err := p.Prune(context.Background(), nil); err != nil || len(removed) != 0 {
		t.Fatalf("prune without a root: %v %v", removed, err)
	}
}

func TestPruneRemovesSupersededGenerationForSameTarget(t *testing.T) {
	fs := hostfake.NewFiles("/run/gw")
	creds := &hostfake.Creds{}
	mA, cipherA := material(t, creds)
	mB, cipherB := material(t, creds)
	p := &Placer{
		Root:      root,
		User:      "gw",
		Directory: directory{},
		Files:     fs,
		Creds:     creds,
		Keys:      keys{mA.Key: cipherA, mB.Key: cipherB},
	}

	genA, err := p.Place(context.Background(), root+"/site-1", mA)
	if err != nil {
		t.Fatal(err)
	}
	genB, err := p.Place(context.Background(), root+"/site-1", mB)
	if err != nil {
		t.Fatal(err)
	}
	if genA.Dir == genB.Dir {
		t.Fatalf("expected distinct generation dirs for distinct certs: %s", genA.Dir)
	}

	removed, err := p.Prune(context.Background(), []string{genB.Dir})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(removed, []string{genA.Dir}) {
		t.Fatalf("removed %v, want [%s]", removed, genA.Dir)
	}
	if ok, _ := fs.Exists(genA.Dir); ok {
		t.Fatalf("superseded generation dir %s still exists", genA.Dir)
	}
	if ok, _ := fs.Exists(genA.Key); ok {
		t.Fatalf("superseded plaintext private key %s still exists", genA.Key)
	}
	if ok, _ := fs.Exists(genB.Key); !ok {
		t.Fatalf("active generation key %s missing after prune", genB.Key)
	}
	if ok, _ := fs.Exists(genB.Chain); !ok {
		t.Fatalf("active generation chain %s missing after prune", genB.Chain)
	}
}
