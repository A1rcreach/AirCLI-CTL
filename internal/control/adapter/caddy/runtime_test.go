package caddy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

func placedPair(t *testing.T, dir, name string) port.GatewayCert {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "a.example.org"}, DNSNames: []string{"a.example.org"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	pk, _ := x509.MarshalPKCS8PrivateKey(k)
	c := port.GatewayCert{Name: name, Chain: filepath.Join(dir, name+".crt"), Key: filepath.Join(dir, name+".key")}
	_ = os.WriteFile(c.Chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(c.Key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), 0o600)
	h := sha256.Sum256(der)
	c.Fingerprint = hex.EncodeToString(h[:])
	return c
}

func TestRuntimeLoadsAndVerifiesThePlacedLeaf(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "admin.sock")
	l, err := (&fakeListen{}).addr()
	if err != nil {
		t.Fatal(err)
	}
	admin, err := fakecaddy.Serve(sock, "", fakecaddy.Options{TLSAddr: l})
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	r := &Runtime{Admin: sock, TLSAddr: l, Attempts: 2, Pause: 10 * time.Millisecond}
	if !strings.Contains(string(r.Startup()), "admin unix/"+sock+"|0660") || fakecaddy.AdminSocket(string(r.Startup())) != sock {
		t.Fatalf("startup:\n%s", r.Startup())
	}
	cfg := gateway.Config{Console: gateway.Console{Addr: "127.0.0.1:1"},
		Sites: []gateway.Site{{Name: "a", Hosts: []string{"a.example.org"}, Cert: "site", Routes: []gateway.Route{{Path: "/", Upstream: "127.0.0.1:2"}}}}}
	root := filepath.Join(dir, "certs")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	p := port.GatewayPlacement{Root: root, Certs: map[string]port.GatewayCert{"site": placedPair(t, root, "site-1")}}
	ctx := context.Background()
	if err := r.Load(ctx, cfg, p); err != nil {
		t.Fatal(err)
	}
	if admin.Loads() != 1 {
		t.Fatalf("%d loads", admin.Loads())
	}
	if err := r.Verify(ctx, cfg, p); err != nil {
		t.Fatalf("health check: %v", err)
	}
	// a leaf other than the one placed fails the health check
	other := p.Certs["site"]
	other.Fingerprint = placedPair(t, root, "site-2").Fingerprint
	if err := r.Verify(ctx, cfg, port.GatewayPlacement{Root: root, Certs: map[string]port.GatewayCert{"site": other}}); err == nil {
		t.Fatal("a different leaf passed the health check")
	}
	if err := r.Load(ctx, cfg, port.GatewayPlacement{Root: root}); err == nil || admin.Loads() != 1 {
		t.Fatalf("a certificate without placed files loaded: %v", err)
	}
	// nothing but the placed files may name the placement root: an
	// upstream socket under it is refused before Caddy sees it
	bad := cfg
	bad.Sites = append([]gateway.Site{}, cfg.Sites...)
	bad.Sites[0].Routes = []gateway.Route{{Path: "/", Upstream: "unix:" + root + "/x.sock"}}
	if err := r.Load(ctx, bad, p); fault.KindOf(err) != fault.Unsafe || admin.Loads() != 1 {
		t.Fatalf("an upstream under the placement root: %v", err)
	}
}

// The adapted form is checked too: a string naming the placement root
// is only accepted as a placed file or as text of tls lines.
func TestCheckAdaptedRefusesOtherUsesOfThePlacementRoot(t *testing.T) {
	p := port.GatewayPlacement{Root: "/run/gw/certs", Certs: map[string]port.GatewayCert{"a": {Chain: "/run/gw/certs/a-1.crt", Key: "/run/gw/certs/a-1.key"}}}
	for doc, ok := range map[string]bool{
		`{"apps":{"tls":{"certificates":{"load_files":[{"certificate":"/run/gw/certs/a-1.crt","key":"/run/gw/certs/a-1.key"}]}}}}`: true,
		`{"@caddyfile":"x {\n\ttls /run/gw/certs/a-1.crt /run/gw/certs/a-1.key\n}"}`:                                               true,
		`{"apps":{"http":{"servers":{"s":{"routes":[{"handle":[{"handler":"file_server","root":"/run/gw/certs"}]}]}}}}}`:           false,
		`{"apps":{"x":{"file":"/run/gw/certs/a-1.key.tmp"}}}`:                                                                      false,
		`{"@caddyfile":"x {\n\troot * /run/gw/certs\n\tfile_server\n}"}`:                                                           false,
		`{"/run/gw/certs":1}`:                        false,
		`{"apps":{"x":{"file":"/run/gw/certs2/k"}}}`: true, // another directory
	} {
		if err := checkAdapted([]byte(doc), p); (err == nil) != ok {
			t.Errorf("%s: %v", doc, err)
		}
	}
}
