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
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/sandbox"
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

// loopbacks are listeners standing in for the descriptors a generation
// inherits (FDHTTP, FDHTTPS, FDVerify).
func loopbacks(t *testing.T) map[int]net.Listener {
	t.Helper()
	ls := map[int]net.Listener{}
	for _, fd := range []int{FDHTTP, FDHTTPS, FDVerify} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		ls[fd] = l
	}
	return ls
}

func TestRuntimeLoadsAndVerifiesThePlacedLeaf(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "admin.sock")
	ls := loopbacks(t)
	admin, err := fakecaddy.Serve(sock, (&Runtime{}).head(sock), fakecaddy.Options{Listener: func(fd int) (net.Listener, error) {
		if l := ls[fd]; l != nil {
			return l, nil
		}
		return nil, fmt.Errorf("descriptor %d", fd)
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	g := port.GatewayGeneration{Number: 1, Admin: sock, Verify: ls[FDVerify].Addr().String()}
	r := &Runtime{Attempts: 2, Pause: 10 * time.Millisecond}
	if !strings.Contains((&Runtime{}).head(sock), "admin unix/"+sock+"|0600") || fakecaddy.AdminSocket((&Runtime{}).head(sock)) != sock {
		t.Fatalf("startup:\n%s", (&Runtime{}).head(sock))
	}
	// the real caddy refuses h3 on inherited descriptors (network "fd")
	if !strings.Contains((&Runtime{}).head(sock), "\tservers {\n\t\tprotocols h1 h2\n\t}\n") {
		t.Fatalf("startup leaves HTTP/3 on:\n%s", (&Runtime{}).head(sock))
	}
	ctx := context.Background()
	if err := r.Ready(ctx, g); err != nil {
		t.Fatalf("ready: %v", err)
	}
	cfg := gateway.Config{Console: gateway.Console{Addr: "127.0.0.1:1"},
		Sites: []gateway.Site{{Name: "a", Hosts: []string{"a.example.org"}, Cert: "site", Routes: []gateway.Route{{Path: "/", Upstream: "127.0.0.1:2"}}}}}
	root := filepath.Join(dir, "certs")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	p := port.GatewayPlacement{Root: root, Certs: map[string]port.GatewayCert{"site": placedPair(t, root, "site-1")}}
	if err := r.Load(ctx, g, cfg, p); err != nil {
		t.Fatal(err)
	}
	if admin.Loads() != 1 {
		t.Fatalf("%d loads", admin.Loads())
	}
	if err := r.Verify(ctx, g, cfg, p); err != nil {
		t.Fatalf("health check: %v", err)
	}
	// a leaf other than the one placed fails the health check
	other := p.Certs["site"]
	other.Fingerprint = placedPair(t, root, "site-2").Fingerprint
	if err := r.Verify(ctx, g, cfg, port.GatewayPlacement{Root: root, Certs: map[string]port.GatewayCert{"site": other}}); err == nil {
		t.Fatal("a different leaf passed the health check")
	}
	if err := r.Load(ctx, g, cfg, port.GatewayPlacement{Root: root}); err == nil || admin.Loads() != 1 {
		t.Fatalf("a certificate without placed files loaded: %v", err)
	}
	// nothing but the placed files may name the placement root: an
	// upstream socket under it is refused before Caddy sees it
	bad := cfg
	bad.Sites = append([]gateway.Site{}, cfg.Sites...)
	bad.Sites[0].Routes = []gateway.Route{{Path: "/", Upstream: "unix:" + root + "/x.sock"}}
	if err := r.Load(ctx, g, bad, p); fault.KindOf(err) != fault.SafetyCheck || admin.Loads() != 1 {
		t.Fatalf("an upstream under the placement root: %v", err)
	}
	// another generation's admin socket is not this one's
	if err := r.Ready(ctx, port.GatewayGeneration{Number: 2, Admin: filepath.Join(dir, "none.sock")}); err == nil {
		t.Fatal("a generation without an admin endpoint is ready")
	}
}

// recordLauncher records the policy and wraps argv like the sandbox does.
type recordLauncher struct{ pol sandbox.Policy }

func (l *recordLauncher) Command(p sandbox.Policy, argv []string) ([]string, error) {
	l.pol = p
	return append([]string{"/sandbox", "--"}, argv...), nil
}

// Command makes a generation: its own directory with the startup file
// naming its admin socket, the sandboxed argv with a policy that writes
// only that directory and reads the placement root, the three inherited
// descriptors and its own loopback address; Release removes the
// directory.
func TestRuntimeCommandMakesAGeneration(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "certs")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[int]*os.File{}
	for fd, l := range loopbacks(t) {
		f, err := l.(*net.TCPListener).File()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		files[fd] = f
	}
	lr := &recordLauncher{}
	r := &Runtime{Program: "/usr/bin/caddy", Dir: filepath.Join(dir, "gw"), HTTP: files[FDHTTP], HTTPS: files[FDHTTPS], Sandbox: lr,
		Root: func(context.Context) (string, error) { return root, nil }}
	if _, err := (&Runtime{Dir: dir, Sandbox: lr}).Command(1); fault.KindOf(err) != fault.Unsupported {
		t.Fatalf("no public listeners: %v", err)
	}
	c, err := r.Command(7)
	if err != nil {
		t.Fatal(err)
	}
	gdir := filepath.Join(dir, "gw", "gen-7")
	want := []string{"/sandbox", "--", "/usr/bin/caddy", "run", "--config", filepath.Join(gdir, "caddyfile"), "--adapter", "caddyfile"}
	if strings.Join(c.Argv, " ") != strings.Join(want, " ") {
		t.Fatalf("argv %q", c.Argv)
	}
	if c.Generation.Number != 7 || c.Generation.Admin != filepath.Join(gdir, "admin.sock") || !strings.HasPrefix(c.Generation.Verify, "127.0.0.1:") {
		t.Fatalf("generation %+v", c.Generation)
	}
	b, err := os.ReadFile(filepath.Join(gdir, "caddyfile"))
	if err != nil || fakecaddy.AdminSocket(string(b)) != c.Generation.Admin {
		t.Fatalf("startup file: %s %v", b, err)
	}
	if len(c.Files) != 3 || c.Files[0] != files[FDHTTP] || c.Files[1] != files[FDHTTPS] {
		t.Fatalf("files %v", c.Files)
	}
	if strings.Join(lr.pol.Write, ",") != gdir || !slices.Contains(lr.pol.Read, root) || strings.Join(lr.pol.Exec, ",") != "/usr/bin/caddy" || lr.pol.BindTCP {
		t.Fatalf("policy %+v", lr.pol)
	}
	if !slices.Contains(c.Env, "HOME="+filepath.Join(gdir, "data")) {
		t.Fatalf("env %q", c.Env)
	}
	c.Release()
	if _, err := os.Stat(gdir); !os.IsNotExist(err) {
		t.Fatalf("generation directory after Release: %v", err)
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

// The redirects name the port the inherited https listener is bound to.
func TestRuntimeHTTPSPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	f, err := l.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got, want := (&Runtime{HTTPS: f}).httpsPort(), l.Addr().(*net.TCPAddr).Port; got != want {
		t.Fatalf("port %d, want %d", got, want)
	}
	if got := (&Runtime{}).httpsPort(); got != 0 {
		t.Fatalf("no listener: %d", got)
	}
}
