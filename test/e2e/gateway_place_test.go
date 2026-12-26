package e2e_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/pem"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

// importCert imports a certificate for name with a fresh key; it returns
// the key.
func importCert(t *testing.T, w *world.World, name string, hosts []string) *ecdsa.PrivateKey {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	w.Must("alice", api.OpCertImport, api.CertImportParams{Name: name, Chain: signFor(t, k.Public(), hosts), Key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}, nil)
	return k
}

// placedFiles lists the placement root.
func placedFiles(t *testing.T, w *world.World) []string {
	t.Helper()
	l, err := w.Files.List(world.PlacementRoot)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func webSite() api.GatewaySiteSetParams {
	return api.GatewaySiteSetParams{Site: api.GatewaySite{Name: "web", Hosts: []string{"web.example.org"}, Cert: "web", Routes: []api.GatewayRoute{consoleRoute}}}
}

// withCertSite imports certificate web and applies
// a site using it.
func withCertSite(t *testing.T, w *world.World) {
	t.Helper()
	importCert(t, w, "web", []string{"web.example.org"})
	w.Must("alice", api.OpGatewaySiteSet, webSite(), nil)
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
}

// A site with a certificate: apply has the host agent place its chain and
// key under the placement root (0700, files 0600, the control service's
// account, whose gateway child reads them;
// the key the one imported) and only then loads; the configuration names
// the placed files, the health check saw the placed leaf. A replaced
// certificate is a new target, written before the load; the old files go
// after it, and the placement before is recorded as previous.
func TestGatewayPlacesCertificates(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	k := importCert(t, w, "web", []string{"web.example.org"})
	w.Must("alice", api.OpGatewaySiteSet, webSite(), nil)
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	files := placedFiles(t, w)
	if len(files) != 1 || !strings.Contains(files[0], ".gen-") || !strings.HasPrefix(files[0], "web-") {
		t.Fatalf("placed %v", files)
	}
	genDir := path.Join(world.PlacementRoot, files[0])
	targetName, _, _ := strings.Cut(files[0], ".gen-")
	base := path.Join(world.PlacementRoot, targetName)
	di, _ := w.Files.Stat(world.PlacementRoot)
	key, ki, _ := w.Files.ReadFile(path.Join(genDir, "tls.key"), 1<<20)
	_, ci, _ := w.Files.ReadFile(path.Join(genDir, "tls.crt"), 1<<20)
	if di.Mode != 0o700 || di.UID != w.CTLUser().UID || ki.Mode != 0o600 || ki.UID != w.CTLUser().UID || ci.Mode != 0o600 || ci.UID != w.CTLUser().UID {
		t.Fatalf("modes dir %o/%d key %o/%d crt %o/%d", di.Mode, di.UID, ki.Mode, ki.UID, ci.Mode, ci.UID)
	}
	b, _ := pem.Decode(key)
	got, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil || !got.(*ecdsa.PrivateKey).Equal(k) {
		t.Fatalf("placed key is not the imported one: %v", err)
	}
	if conf := caddyConfig(t, w); !strings.Contains(conf, "tls "+path.Join(genDir, "tls.crt")+" "+path.Join(genDir, "tls.key")) {
		t.Fatalf("caddy runs:\n%s", conf)
	}
	refs := placedRefs(t, w)
	if len(refs) != 1 || refs[0].Current.Target != base || refs[0].Previous.Target != "" {
		t.Fatalf("placed refs %+v", refs)
	}
	var st api.GatewayStatusResult
	w.Must("bob", api.OpGatewayStatus, api.Empty{}, &st)
	if len(st.Certs) != 1 || st.Certs[0].Target != base || st.Certs[0].Fingerprint != refs[0].Current.LeafFingerprint {
		t.Fatalf("status %+v", st)
	}
	// a replaced certificate: a new target loaded, the old files removed
	importCert(t, w, "web", []string{"web.example.org"})
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	now := placedFiles(t, w)
	if len(now) != 1 || now[0] == files[0] {
		t.Fatalf("after the replacement %v (was %v)", now, files)
	}
	if refs = placedRefs(t, w); len(refs) != 1 || refs[0].Previous.Target != base || refs[0].Current.Target == base {
		t.Fatalf("placed refs after the replacement %+v", refs)
	}
}

// A site naming a certificate without an installed chain: nothing is
// placed or loaded (AIR-NOT-FOUND); what the gateway runs and what last
// passed stay.
func TestGatewayApplyNeedsEveryCertificate(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Must("alice", api.OpGatewaySiteSet, site("ctl", []string{"ctl.example.org"}, consoleRoute), nil)
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	before, loads := caddyConfig(t, w), w.Gateway.Admin().Loads()
	importCert(t, w, "web", []string{"web.example.org"})
	w.Must("alice", api.OpGatewaySiteSet, webSite(), nil)
	if err := w.CTLDB.Write(context.Background(), func(tx ctlport.Tx) error { return tx.DeleteCert("web") }); err != nil {
		t.Fatal(err)
	}
	if err := w.As("alice", api.OpGatewayApply, api.Empty{}, nil); err == nil {
		t.Fatal("a site whose certificate is gone applied")
	}
	if l := placedFiles(t, w); len(l) != 0 || w.Gateway.Admin().Loads() != loads || caddyConfig(t, w) != before {
		t.Fatalf("placed %v, %d loads, caddy runs:\n%s", l, w.Gateway.Admin().Loads()-loads, caddyConfig(t, w))
	}
}

// The program refuses the load: the gateway goes back to what last
// passed (placed again, loaded again, checked again), the new target's
// files are removed, gateway.load_failed and gateway.rolled_back say so,
// and the request fails.
func TestGatewayLoadFailureRollsBack(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	withCertSite(t, w)
	before, refs := caddyConfig(t, w), placedRefs(t, w)
	importCert(t, w, "web", []string{"web.example.org", fakecaddy.LoadRefusedHost})
	s := webSite()
	s.Site.Hosts = append(s.Site.Hosts, fakecaddy.LoadRefusedHost)
	w.Must("alice", api.OpGatewaySiteSet, s, nil)
	if err := w.As("alice", api.OpGatewayApply, api.Empty{}, nil); err == nil || !strings.Contains(err.Error(), "err.detail.gateway.rolled_back_configuration_last_passed") {
		t.Fatalf("apply with a refused load: %v", err)
	}
	if got := caddyConfig(t, w); got != before {
		t.Fatalf("caddy runs after the rollback:\n%s\nwant\n%s", got, before)
	}
	if now := placedRefs(t, w); !slices.Equal(now, refs) {
		t.Fatalf("placed refs changed: %+v", now)
	}
	if l := placedFiles(t, w); len(l) != 1 {
		t.Fatalf("placed %v", l)
	} else if base, _, ok := strings.Cut(l[0], ".gen-"); !ok || path.Join(world.PlacementRoot, base) != refs[0].Current.Target {
		t.Fatalf("placed %v", l)
	}
	if ctlEventCount(t, w, api.EventGatewayLoadFailed) != 1 || ctlEventCount(t, w, api.EventGatewayRolledBack) != 1 || ctlEventCount(t, w, api.EventGatewayRollbackFailed) != 0 {
		t.Fatalf("load failure events %d %d %d", ctlEventCount(t, w, api.EventGatewayLoadFailed), ctlEventCount(t, w, api.EventGatewayRolledBack), ctlEventCount(t, w, api.EventGatewayRollbackFailed))
	}
}

// The adapter loads only what it renders from the model, and refuses an
// upstream under the placement root before the program sees it.
func TestGatewayRefusesThePlacementRootOutsideTLS(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	withCertSite(t, w)
	loads := w.Gateway.Admin().Loads()
	leak := webSite()
	leak.Site.Name, leak.Site.Hosts = "leak", []string{"leak.example.org"}
	leak.Site.Routes = []api.GatewayRoute{{Path: "/", Upstream: "unix:" + world.PlacementRoot + "/x.sock"}}
	w.Must("alice", api.OpGatewaySiteSet, leak, nil)
	if err := w.As("alice", api.OpGatewayApply, api.Empty{}, nil); err == nil {
		t.Fatalf("an upstream under the placement root applied: %s", caddyConfig(t, w))
	}
	if w.Gateway.Admin().Loads() != loads+1 { // the rollback's load only
		t.Fatalf("%d loads", w.Gateway.Admin().Loads()-loads)
	}
}

// cert delete is refused while a site references the certificate (the
// control service's check, in the transaction that records the deletion);
// once no site does, it goes, and the host agent removes it without a check
// of its own.
func TestCertDeleteRefusedWhileASiteReferences(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	withCertSite(t, w)
	if err := w.As("alice", api.OpCertDelete, api.NameParams{Name: "web"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("cert delete of a referenced certificate: %v", err)
	}
	w.Must("alice", api.OpGatewaySiteSet, site("web", []string{"web.example.org"}, consoleRoute), nil)
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	if l := placedFiles(t, w); len(l) != 0 {
		t.Fatalf("an unreferenced certificate stays placed: %v", l)
	}
	w.Must("alice", api.OpCertDelete, api.NameParams{Name: "web"}, nil)
}
