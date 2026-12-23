package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"path"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

const goodDropIn = "[Unit]\nDescription=planweb\n[Service]\nUser=ops\nGroup=ops\nSupplementaryGroups=\n" +
	"ExecStart=\nExecStart=\"/usr/bin/sleep\" \"infinity\"\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n" +
	"PrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n" +
	"RestrictSUIDSGID=yes\nLockPersonality=yes\nRestrictNamespaces=yes\nCapabilityBoundingSet=\n"

// dropInStep applies content as the drop-in of unit, expecting the
// drop-in there now.
func dropInStep(w *world.World, unit, content string) api.Step {
	b, _ := json.Marshal(api.UnitDropin{Content: content})
	return api.Step{Intent: api.IntentUnitDropinApply, Target: unit, Payload: b, Expect: current(w, unit)}
}

// current is the digest of unit's drop-in ("" = none).
func current(w *world.World, unit string) string {
	b, _, err := w.UnitFiles.Read(unit)
	if err != nil {
		return ""
	}
	return sha256hex.Sum(b)
}

// unit.dropin.apply writes airctl's drop-in and reloads systemd;
// unit.dropin.remove takes it away again (the test unit starts with a drop-in of its own).
func TestPlanDropInApplyRemove(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	addUnit(t, w, "planweb.service")
	reloads := w.Units.Reloads
	var st api.PlanStatus
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:drop-1", dropInStep(w, "planweb.service", goodDropIn)), &st); err != nil {
		t.Fatal(err)
	}
	got, _, err := w.UnitFiles.Read("planweb.service")
	if err != nil || string(got) != goodDropIn {
		t.Fatalf("drop-in %q (%v)", got, err)
	}
	if w.Units.Reloads == reloads {
		t.Fatal("no daemon-reload after writing the drop-in")
	}
	rm := api.Step{Intent: api.IntentUnitDropinRemove, Target: "planweb.service", Expect: current(w, "planweb.service")}
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:drop-2", rm), &st); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.UnitFiles.Read("planweb.service"); err == nil {
		t.Fatal("drop-in still there")
	}
}

// A failing later step rolls the drop-in back with the rest of the plan.
func TestPlanDropInRollsBack(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	addUnit(t, w, "planweb.service")
	before, _, _ := w.UnitFiles.Read("planweb.service")
	p := unitPlan("ctl:drop-3", dropInStep(w, "planweb.service", goodDropIn),
		api.Step{Intent: api.IntentServiceStart, Target: "missing"})
	if err := w.Daemon(api.OpPlanApply, p, nil); err == nil {
		t.Fatal("plan with a missing unit succeeded")
	}
	if got, _, _ := w.UnitFiles.Read("planweb.service"); string(got) != string(before) {
		t.Fatalf("drop-in not rolled back: %q", got)
	}
}

// The floor refuses before any operation opens: root user, protected unit,
// a non-service unit, a payload on remove.
func TestPlanDropInFloor(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	addUnit(t, w, "planweb.service")
	before, _, _ := w.UnitFiles.Read("planweb.service")
	for name, c := range map[string]struct {
		step api.Step
		code api.Code
	}{
		"root":      {dropInStep(w, "planweb.service", "[Service]\nUser=root\n"), api.CodeSafetyCheck},
		"protected": {dropInStep(w, world.ControlUnit, goodDropIn), api.CodeSafetyCheck},
		"timer":     {dropInStep(w, "planweb.timer", goodDropIn), api.CodeInvalid},
		"payload":   {api.Step{Intent: api.IntentUnitDropinRemove, Target: "planweb.service", Payload: json.RawMessage(`{}`)}, api.CodeInvalid},
		// systemd runs ExecReload= on every reload: a drop-in never sets it
		"exec-reload": {dropInStep(w, "planweb.service", goodDropIn+"ExecReload=/bin/kill -HUP $MAINPID\n"), api.CodeSafetyCheck},
	} {
		err := w.Daemon(api.OpPlanApply, unitPlan("ctl:floor-"+name, c.step), nil)
		if world.Code(err) != c.code {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, _, _ := w.UnitFiles.Read("planweb.service"); string(got) != string(before) {
		t.Fatal("a refused plan wrote the drop-in")
	}
}

// vendorUnit writes a vendor unit file (outside the unit directory).
func vendorUnit(t *testing.T, w *world.World, unit string) (string, []byte) {
	t.Helper()
	p := path.Join(w.UnitFiles.VendorDir, unit)
	text := []byte("[Unit]\nDescription=vendor " + unit + "\n[Service]\nExecStart=/usr/bin/sleep infinity\n[Install]\nWantedBy=multi-user.target\n")
	for _, d := range []string{"/usr", "/usr/lib", "/usr/lib/systemd", w.UnitFiles.VendorDir} {
		if err := w.UnitFiles.FS.EnsureDir(d, 0o755, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.UnitFiles.FS.WriteFile(p, text, 0o644, 0, 0); err != nil {
		t.Fatal(err)
	}
	return p, text
}

// TestVendorUnitUntouched: a unit with a vendor file gets airctl's
// drop-in only: no unit file is written over or beside it, and the vendor
// file keeps every byte through apply and remove.
func TestVendorUnitUntouched(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	vp, text := vendorUnit(t, w, "planweb.service")
	registerUnit(t, w, "planweb.service")
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:vendor-1", dropInStep(w, "planweb.service", goodDropIn)), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.UnitFiles.FS.ReadFile(path.Join(w.UnitFiles.UnitDir, "planweb.service"), 1<<20); err == nil {
		t.Fatal("a unit file was written in the unit directory over the vendor unit")
	}
	if st, _ := w.Units.Status(context.Background(), "planweb.service"); st.FragmentPath != vp {
		t.Fatalf("fragment %q, want the vendor file", st.FragmentPath)
	}
	rm := api.Step{Intent: api.IntentUnitDropinRemove, Target: "planweb.service", Expect: current(w, "planweb.service")}
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:vendor-2", rm), nil); err != nil {
		t.Fatal(err)
	}
	if got, _, err := w.UnitFiles.FS.ReadFile(vp, 1<<20); err != nil || !bytes.Equal(got, text) {
		t.Fatalf("vendor unit changed: %q %v", got, err)
	}
}

// TestBaseUnitMarkerAndInstall: a unit with no file gets airctl's base
// unit, marked on its first line and keeping [Install] WantedBy=
// multi-user.target (systemd does not load a unit with drop-ins only);
// removing the drop-in removes the base, never an admin's own unit file.
func TestBaseUnitMarkerAndInstall(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	registerUnit(t, w, "planweb.service")
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:base-1", dropInStep(w, "planweb.service", goodDropIn)), nil); err != nil {
		t.Fatal(err)
	}
	base, err := w.UnitFiles.Fragment("planweb.service")
	if err != nil || !strings.HasPrefix(string(base), "# airctl base unit") || !strings.Contains(string(base), "[Install]\nWantedBy=multi-user.target\n") {
		t.Fatalf("base unit %q %v", base, err)
	}
	if strings.Contains(string(base), "ExecStart") {
		t.Fatal("the base unit carries settings (they belong in the drop-in)")
	}
	rm := api.Step{Intent: api.IntentUnitDropinRemove, Target: "planweb.service", Expect: current(w, "planweb.service")}
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:base-2", rm), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := w.UnitFiles.Fragment("planweb.service"); err == nil {
		t.Fatal("the base unit outlived its drop-in")
	}
	// an admin's own unit file is extended, and kept on removal
	own := []byte("[Service]\nExecStart=/usr/bin/sleep infinity\n")
	if err := w.UnitFiles.FS.WriteFile(path.Join(w.UnitFiles.UnitDir, "planweb.service"), own, 0o644, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:base-3", dropInStep(w, "planweb.service", goodDropIn)), nil); err != nil {
		t.Fatal(err)
	}
	rm.Expect = current(w, "planweb.service")
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:base-4", rm), nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := w.UnitFiles.Fragment("planweb.service"); !bytes.Equal(got, own) {
		t.Fatalf("the admin's unit file changed: %q", got)
	}
}

// TestDropInOnlyPath: applying a drop-in changes exactly one file,
// <unit>.d/50-airctl.conf (plus the base unit when the unit has none).
func TestDropInOnlyPath(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	vendorUnit(t, w, "planweb.service")
	registerUnit(t, w, "planweb.service")
	before := map[string]string{}
	for _, p := range w.UnitFiles.FS.Paths() {
		b, _, _ := w.UnitFiles.FS.ReadFile(p, 1<<20)
		before[p] = string(b)
	}
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:only-1", dropInStep(w, "planweb.service", goodDropIn)), nil); err != nil {
		t.Fatal(err)
	}
	var changed []string
	for _, p := range w.UnitFiles.FS.Paths() {
		if strings.HasPrefix(p, w.UnitFiles.UnitDir+"/") || strings.HasPrefix(p, w.UnitFiles.VendorDir+"/") {
			if b, _, _ := w.UnitFiles.FS.ReadFile(p, 1<<20); before[p] != string(b) {
				changed = append(changed, p)
			}
		}
	}
	want := path.Join(w.UnitFiles.UnitDir, "planweb.service.d", "50-airctl.conf")
	if len(changed) != 1 || changed[0] != want || w.UnitFiles.DropInPath("planweb.service") != want {
		t.Fatalf("changed %v, want only %s", changed, want)
	}
}
