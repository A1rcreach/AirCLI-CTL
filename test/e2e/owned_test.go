package e2e_test

import (
	"context"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

func ownedOf(t *testing.T, w *world.World, path string) (api.OwnedItem, bool) {
	t.Helper()
	var res api.OwnedResult
	if err := w.Daemon(api.OpStateOwned, api.Empty{}, &res); err != nil {
		t.Fatal(err)
	}
	for _, it := range res.Items {
		if it.Path == path {
			return it, true
		}
	}
	return api.OwnedItem{}, false
}

// The owned ledger commits with the plan's operation: a committed plan
// records what it wrote (and forgets what it removed); a rolled-back plan
// leaves the ledger as it was.
func TestOwnedCommitSameTx(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	addUnit(t, w, "planweb.service")
	path := w.UnitFiles.DropInPath("planweb.service")
	p := unitPlan("ctl:own-1", dropInStep(w, "planweb.service", goodDropIn),
		api.Step{Intent: api.IntentServiceStart, Target: "missing"})
	if err := w.Daemon(api.OpPlanApply, p, nil); err == nil {
		t.Fatal("plan with a missing unit succeeded")
	}
	if _, ok := ownedOf(t, w, path); ok {
		t.Fatal("a rolled-back plan recorded the drop-in")
	}
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:own-2", dropInStep(w, "planweb.service", goodDropIn)), nil); err != nil {
		t.Fatal(err)
	}
	it, ok := ownedOf(t, w, path)
	if !ok || it.Kind != string(machine.KindDropIn) || it.Service != "planweb" || it.Digest != sha256hex.Sum([]byte(goodDropIn)) || it.Drift != "" {
		t.Fatalf("owned after commit: %+v (%v)", it, ok)
	}
	rm := api.Step{Intent: api.IntentUnitDropinRemove, Target: "planweb.service", Expect: current(w, "planweb.service")}
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:own-3", rm), nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := ownedOf(t, w, path); ok {
		t.Fatal("removed drop-in still owned")
	}
}

// A scan marks owned files changed or removed outside airctl, and clears
// the mark when the content is back.
func TestOwnedScanFindsDrift(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	addUnit(t, w, "planweb.service")
	path := w.UnitFiles.DropInPath("planweb.service")
	if err := w.Daemon(api.OpPlanApply, unitPlan("ctl:own-4", dropInStep(w, "planweb.service", goodDropIn)), nil); err != nil {
		t.Fatal(err)
	}
	scan := func(want string) {
		t.Helper()
		if err := w.App.Scheduler.Owned.Scan(context.Background()); err != nil {
			t.Fatal(err)
		}
		it, _ := ownedOf(t, w, path)
		if it.Drift != want || (want != "") != (it.Since != 0) {
			t.Fatalf("drift %q since %d, want %q", it.Drift, it.Since, want)
		}
	}
	scan("")
	if err := w.Files.WriteFile(path, []byte("[Service]\nUser=root\n"), 0o644, 0, 0); err != nil {
		t.Fatal(err)
	}
	scan(string(machine.Modified))
	if err := w.Files.Remove(path); err != nil {
		t.Fatal(err)
	}
	scan(string(machine.Missing))
	if err := w.Files.WriteFile(path, []byte(goodDropIn), 0o644, 0, 0); err != nil {
		t.Fatal(err)
	}
	scan("")
}

// state.owned is a internal read: no account reaches it through the control
// service.
func TestStateOwnedLinkOnly(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if world.Code(w.As("alice", api.OpStateOwned, api.Empty{}, nil)) != api.CodeDenied {
		t.Fatal("an administrator read state.owned through the control service")
	}
}
