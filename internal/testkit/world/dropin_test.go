package world

import (
	"encoding/json"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
)

const goodDropIn = "[Unit]\nDescription=planweb\n[Service]\nUser=ops\nGroup=ops\nSupplementaryGroups=\n" +
	"ExecStart=\nExecStart=\"/usr/bin/sleep\" \"infinity\"\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\n" +
	"PrivateTmp=yes\nPrivateDevices=yes\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\n" +
	"RestrictSUIDSGID=yes\nLockPersonality=yes\nRestrictNamespaces=yes\nCapabilityBoundingSet=\n"

// dropInStep applies content as the drop-in of unit, expecting the
// drop-in there now.
func dropInStep(w *World, unit, content string) api.Step {
	b, _ := json.Marshal(api.UnitDropin{Content: content})
	return api.Step{Intent: api.IntentUnitDropinApply, Target: unit, Payload: b, Expect: current(w, unit)}
}

// current is the digest of unit's drop-in ("" = none).
func current(w *World, unit string) string {
	b, _, err := w.UnitFiles.Read(unit)
	if err != nil {
		return ""
	}
	return machine.Digest(b)
}

// unit.dropin.apply writes airctl's drop-in and reloads systemd;
// unit.dropin.remove takes it away again (the test unit starts with a drop-in of its own).
func TestPlanDropInApplyRemove(t *testing.T) {
	w := New(t)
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
	w := New(t)
	addUnit(t, w, "planweb.service")
	before, _, _ := w.UnitFiles.Read("planweb.service")
	p := unitPlan("ctl:drop-3", dropInStep(w, "planweb.service", goodDropIn),
		api.Step{Intent: api.IntentUnitStart, Target: "missing.service"})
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
	w := New(t)
	addUnit(t, w, "planweb.service")
	before, _, _ := w.UnitFiles.Read("planweb.service")
	for name, s := range map[string]api.Step{
		"root":      dropInStep(w, "planweb.service", "[Service]\nUser=root\n"),
		"protected": dropInStep(w, CTLUnit, goodDropIn),
		"timer":     dropInStep(w, "planweb.timer", goodDropIn),
		"payload":   {Intent: api.IntentUnitDropinRemove, Target: "planweb.service", Payload: json.RawMessage(`{}`)},
	} {
		err := w.Daemon(api.OpPlanApply, unitPlan("ctl:floor-"+name, s), nil)
		if Code(err) != api.CodeUnsafe {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, _, _ := w.UnitFiles.Read("planweb.service"); string(got) != string(before) {
		t.Fatal("a refused plan wrote the drop-in")
	}
}
