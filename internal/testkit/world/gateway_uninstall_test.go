package world

import (
	"context"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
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
	var r api.Receipt
	if err := w.As("bob", api.OpGatewayUninstall, api.Empty{}, &r); err == nil {
		t.Fatal("an account of the user role uninstalled the gateway")
	}
	w.Must("alice", api.OpGatewayUninstall, api.Empty{}, &r)
	if r.OpID == "" || r.Unit != GatewayUnit || !strings.Contains(r.Message, "after this reply") {
		t.Fatalf("receipt %+v", r)
	}
	if e := waitOutcome(t, w, r.OpID); e.Kind != api.EventGatewayUninstalled || e.Subject != GatewayUnit {
		t.Fatalf("outcome %+v", e)
	}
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

// A step failing after the receipt (stopping the unit) rolls the whole
// uninstall back: the stored sites return, the gateway runs again with
// its sites placed; the event gateway.uninstall_failed and one
// notification of the administrators say so.
func TestGatewayUninstallRollsBack(t *testing.T) {
	w := New(t)
	w.Must("alice", api.OpGatewayInstall, api.Empty{}, nil)
	w.Must("alice", api.OpGatewaySiteSet, site("ctl", []string{"ctl.example.org"}, consoleRoute), nil)
	w.Must("alice", api.OpGatewayApply, api.Empty{}, nil)
	sites, _, _ := w.Files.ReadFile(w.Layout.GatewaySites(), 1<<20)
	w.Must("alice", api.OpGatewaySiteDelete, api.NameParams{Name: "ctl"}, nil)
	w.Units.FailOnce["stop "+GatewayUnit] = true
	var r api.Receipt
	w.Must("alice", api.OpGatewayUninstall, api.Empty{}, &r)
	if e := waitOutcome(t, w, r.OpID); e.Kind != api.EventGatewayUninstallFailed || e.Subject != GatewayUnit {
		t.Fatalf("outcome %+v", e)
	}
	notified := 0
	es, _ := w.App.Scheduler.Events.Since(context.Background(), 0, 10000)
	for _, e := range es {
		if e.Kind == "notify.draft" && e.Subject == api.EventGatewayUninstallFailed {
			notified++
		}
	}
	if notified != 1 {
		t.Fatalf("%d uninstall failure notifications", notified)
	}
	if got, _, _ := w.Files.ReadFile(w.Layout.GatewaySites(), 1<<20); string(got) != string(sites) {
		t.Fatalf("stored sites not restored: %q", got)
	}
	for _, f := range []string{GatewayConfig, path.Join("/etc/systemd/system", GatewayUnit), w.UnitFiles.DropInPath(GatewayUnit)} {
		if ok, _ := w.Files.Exists(f); !ok {
			t.Errorf("%s gone after the rollback", f)
		}
	}
	st, _ := w.Units.Status(context.Background(), GatewayUnit)
	if st.ActiveState != "active" || st.UnitFileState != "enabled" {
		t.Fatalf("gateway unit after the rollback: %+v", st)
	}
	start, _, _ := w.Files.ReadFile(GatewayConfig, 1<<20)
	w.caddyRuns(t, append(start, sites...))
}

// waitOutcome waits for the outcome event of the uninstall receipt opID.
func waitOutcome(t *testing.T, w *World, opID string) port.Event {
	t.Helper()
	for range 500 {
		es, err := w.App.Scheduler.Events.Since(context.Background(), 0, 10000)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			if (e.Kind == api.EventGatewayUninstalled || e.Kind == api.EventGatewayUninstallFailed) && e.Data == opID {
				return e
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no outcome event for the uninstall %s", opID)
	return port.Event{}
}
