package world

import (
	"context"
	"path"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// gateway uninstall fails closed while sites are defined (AIR-CONFLICT,
// nothing touched); with none it removes, in one plan, the stored sites
// and placed certificates, stops and disables the unit and deletes the
// drop-in, the base unit and the startup file. The certificate stays;
// gateway apply then says not installed, and install works again.
func TestGatewayUninstall(t *testing.T) {
	w := New(t)
	withCertSite(t, w)
	if err := w.As("alice", api.OpGatewayUninstall, api.Empty{}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("uninstall with sites: %v", err)
	}
	if ok, _ := w.Files.Exists(w.Layout.GatewaySites()); !ok || len(placedFiles(t, w)) != 2 {
		t.Fatal("the refused uninstall touched the gateway")
	}
	w.Must("alice", api.OpGatewaySiteDelete, api.NameParams{Name: "web"}, nil)
	w.Must("alice", api.OpGatewayUninstall, api.Empty{}, nil)
	for _, f := range []string{w.Layout.GatewaySites(), GatewayConfig, path.Join("/etc/systemd/system", GatewayUnit), w.UnitFiles.DropInPath(GatewayUnit)} {
		if ok, _ := w.Files.Exists(f); ok {
			t.Errorf("%s left after the uninstall", f)
		}
	}
	if l := placedFiles(t, w); len(l) != 0 {
		t.Errorf("placed files left: %v", l)
	}
	st, _ := w.Units.Status(context.Background(), GatewayUnit)
	if st.ActiveState == "active" || st.UnitFileState == "enabled" {
		t.Errorf("gateway unit after the uninstall: %+v", st)
	}
	var l api.CertListResult
	w.Must("alice", api.OpCertList, api.Empty{}, &l)
	if len(l.Certs) != 1 {
		t.Errorf("certificates after the uninstall: %+v", l)
	}
	if err := w.As("alice", api.OpGatewayApply, api.Empty{}, nil); Code(err) != api.CodeNotInstalled {
		t.Errorf("apply after the uninstall: %v", err)
	}
	w.Must("alice", api.OpGatewayInstall, api.Empty{}, nil)
}

// A failing last step (the base unit replaced by an administrator's unit
// file) rolls the whole uninstall back: the drop-in and the stored sites
// return, the gateway runs again with its sites and certificates placed.
func TestGatewayUninstallRollsBack(t *testing.T) {
	w := New(t)
	w.Must("alice", api.OpGatewayInstall, api.Empty{}, nil)
	w.Must("alice", api.OpGatewaySiteSet, site("ctl", []string{"ctl.example.org"}, consoleRoute), nil)
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	sites, _, _ := w.Files.ReadFile(w.Layout.GatewaySites(), 1<<20)
	w.Must("alice", api.OpGatewaySiteDelete, api.NameParams{Name: "ctl"}, nil)
	base := path.Join("/etc/systemd/system", GatewayUnit)
	admin := []byte("[Service]\nExecStart=/usr/bin/other\n")
	_ = w.Files.WriteFile(base, admin, 0o644, 0, 0)
	if err := w.As("alice", api.OpGatewayUninstall, api.Empty{}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("uninstall over an administrator's unit file: %v", err)
	}
	if got, _, _ := w.Files.ReadFile(base, 1<<20); string(got) != string(admin) {
		t.Fatalf("base unit %q", got)
	}
	if got, _, _ := w.Files.ReadFile(w.Layout.GatewaySites(), 1<<20); string(got) != string(sites) {
		t.Fatalf("stored sites not restored: %q", got)
	}
	if _, _, err := w.UnitFiles.Read(GatewayUnit); err != nil {
		t.Fatalf("drop-in not restored: %v", err)
	}
	st, _ := w.Units.Status(context.Background(), GatewayUnit)
	if st.ActiveState != "active" || st.UnitFileState != "enabled" {
		t.Fatalf("gateway unit after the rollback: %+v", st)
	}
	start, _, _ := w.Files.ReadFile(GatewayConfig, 1<<20)
	w.caddyRuns(t, append(start, sites...))
}
