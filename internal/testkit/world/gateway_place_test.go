package world

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"path"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlcaddy "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/caddy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
)

const gwCerts = "/run/caddy/certs"

// importCert imports a certificate for name with a fresh key; it returns
// the key.
func importCert(t *testing.T, w *World, name string, hosts []string) *ecdsa.PrivateKey {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	w.Must("alice", api.OpCertImport, api.CertImportParams{Name: name, Chain: signFor(t, k.Public(), hosts), Key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}, nil)
	return k
}

// placedFiles lists the gateway's certs/ directory.
func placedFiles(t *testing.T, w *World) []string {
	t.Helper()
	l, err := w.Files.List(gwCerts)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// A site with a certificate: apply places its key and chain in the
// gateway's runtime directory (certs/ 0700, files 0600, the gateway
// account's; the key the one imported) and only then loads the sites
// with the marker turned into those paths. A replaced certificate is a
// new pair of files, written before the load; the old pair goes after it.
func TestGatewayPlacesCertificates(t *testing.T) {
	w := New(t)
	w.Must("alice", api.OpGatewayInstall, api.Empty{}, nil)
	k := importCert(t, w, "web", []string{"web.example.org"})
	w.Must("alice", api.OpGatewaySiteSet, api.GatewaySiteSetParams{Site: api.GatewaySite{Name: "web", Hosts: []string{"web.example.org"}, Cert: "web", Routes: []api.GatewayRoute{consoleRoute}}}, nil)
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	sites, _, _ := w.Files.ReadFile(w.Layout.GatewaySites(), 1<<20)
	if !strings.Contains(string(sites), "\ttls airctl-cert web\n") || strings.Contains(string(sites), "/") && strings.Contains(string(sites), ".key") {
		t.Fatalf("stored sites:\n%s", sites)
	}
	files := placedFiles(t, w)
	if len(files) != 2 || !strings.HasSuffix(files[0], ".crt") || !strings.HasSuffix(files[1], ".key") {
		t.Fatalf("placed %v", files)
	}
	base := path.Join(gwCerts, strings.TrimSuffix(files[0], ".crt"))
	di, _ := w.Files.Stat(gwCerts)
	key, ki, _ := w.Files.ReadFile(base+".key", 1<<20)
	_, ci, _ := w.Files.ReadFile(base+".crt", 1<<20)
	if di.Mode != 0o700 || di.UID != GatewayUID || ki.Mode != 0o600 || ki.UID != GatewayUID || ci.Mode != 0o600 || ci.UID != GatewayUID {
		t.Fatalf("modes dir %o/%d key %o/%d crt %o/%d", di.Mode, di.UID, ki.Mode, ki.UID, ci.Mode, ci.UID)
	}
	b, _ := pem.Decode(key)
	got, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil || !got.(*ecdsa.PrivateKey).Equal(k) {
		t.Fatalf("placed key is not the imported one: %v", err)
	}
	w.caddyRuns(t, w.composed(t, sites, map[string]string{"web": base}))
	// a replaced certificate: new files, loaded, the old pair removed
	importCert(t, w, "web", []string{"web.example.org"})
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	now := placedFiles(t, w)
	if len(now) != 2 || now[0] == files[0] {
		t.Fatalf("after the replacement %v (was %v)", now, files)
	}
	w.caddyRuns(t, w.composed(t, sites, map[string]string{"web": path.Join(gwCerts, strings.TrimSuffix(now[0], ".crt"))}))
}

// A marker naming a certificate the daemon does not hold: nothing is
// placed or loaded (AIR-NOT-FOUND), the stored sites and what the gateway
// runs stay as they were.
func TestGatewayPlacementNeedsEveryCertificate(t *testing.T) {
	w := New(t)
	w.Must("alice", api.OpGatewayInstall, api.Empty{}, nil)
	w.Must("alice", api.OpGatewaySiteSet, site("ctl", []string{"ctl.example.org"}, consoleRoute), nil)
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	before, _, _ := w.Files.ReadFile(w.Layout.GatewaySites(), 1<<20)
	content := "\nhttps://ghost.example.org {\n\ttls airctl-cert ghost\n}\n"
	b, _ := json.Marshal(api.ProxyApply{Content: content})
	p := api.Plan{RequestID: "req-ghost", Key: "ctl:ghost-site", Subject: "gateway", Steps: []api.Step{{Intent: api.IntentProxyApply, Target: "gateway", Payload: b}}}
	if err := w.Daemon(api.OpPlanApply, p, nil); Code(err) != api.CodeNotFound {
		t.Fatalf("sites referencing a missing certificate: %v", err)
	}
	if after, _, _ := w.Files.ReadFile(w.Layout.GatewaySites(), 1<<20); string(after) != string(before) {
		t.Fatalf("stored sites changed:\n%s", after)
	}
	if l := placedFiles(t, w); len(l) != 0 {
		t.Fatalf("placed %v", l)
	}
	w.caddyRuns(t, w.composed(t, before, nil))
}

// The daemon's floor under cert.delete: a certificate the applied sites
// reference is not removed even by a plan sent past the CTL service's
// check (AIR-CONFLICT, files intact); once no applied site references
// it, it goes.
func TestCertRemoveRefusedWhileGatewayReferences(t *testing.T) {
	w := New(t)
	w.Must("alice", api.OpGatewayInstall, api.Empty{}, nil)
	importCert(t, w, "web", []string{"web.example.org"})
	w.Must("alice", api.OpGatewaySiteSet, api.GatewaySiteSetParams{Site: api.GatewaySite{Name: "web", Hosts: []string{"web.example.org"}, Cert: "web", Routes: []api.GatewayRoute{consoleRoute}}}, nil)
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	// the CTL service's own check
	if err := w.As("alice", api.OpCertDelete, api.NameParams{Name: "web"}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("cert delete of a referenced certificate: %v", err)
	}
	// past it: the daemon's floor
	if err := w.Daemon(api.OpPlanApply, sitePlan("ctl:bypass-remove", siteStep(api.IntentCertRemove, "web", "", nil)), nil); Code(err) != api.CodeConflict {
		t.Fatalf("cert.remove past the CTL service: %v", err)
	}
	if ok, _ := w.Files.Exists(path.Join(w.Layout.Certs(), "web", "key.cred")); !ok {
		t.Fatal("the refused remove deleted the key")
	}
	var l api.CertListResult
	w.Must("alice", api.OpCertList, api.Empty{}, &l)
	if len(l.Certs) != 1 {
		t.Fatalf("records %+v", l)
	}
	// the site drops the certificate and is applied: the remove goes through
	w.Must("alice", api.OpGatewaySiteSet, site("web", []string{"web.example.org"}, consoleRoute), nil)
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	if l := placedFiles(t, w); len(l) != 0 {
		t.Fatalf("an unreferenced certificate stays placed: %v", l)
	}
	w.Must("alice", api.OpCertDelete, api.NameParams{Name: "web"}, nil)
}

// What the CTL service renders passes the daemon's floor and names its
// certificates; the two sides' marker and name rule are the same.
func TestRenderedSitesPassTheDaemonFloor(t *testing.T) {
	c := gateway.Config{Console: gateway.Console{Socket: "/run/airctl-ctl/http.sock"}, Sites: []gateway.Site{
		{Name: "a", Hosts: []string{"a.example.org", "www.example.org"}, Cert: "a", Routes: []gateway.Route{{Path: "/", Upstream: gateway.ConsoleUpstream}, {Path: "/grafana", Upstream: "127.0.0.1:3000"}}},
		{Name: "b", Hosts: []string{"b.example.org"}, Routes: []gateway.Route{{Path: "/", Upstream: "unix:/run/b.sock"}}},
	}}
	out, err := ctlcaddy.Renderer{}.Render(c)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := machine.CheckGatewaySites(string(out))
	if err != nil || len(certs) != 1 || certs[0] != "a" {
		t.Fatalf("floor: %v %v\n%s", certs, err, out)
	}
	if machine.GatewayCertMarker != "airctl-cert" || !api.SiteCertName.MatchString("a") || api.SiteCertName.String() != `^[a-z][a-z0-9-]{0,26}$` {
		t.Fatal("the marker or the name rule differ between the two sides")
	}
}
