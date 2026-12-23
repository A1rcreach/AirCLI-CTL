package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// waitFor polls cond (the restart follows the reply in the background).
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// system.control.restart: the receipt (a committed journal operation) comes
// back first; the restart follows it; a failed restart notifies the
// administrators. Only administrators may ask.
func TestCTLReceiptFirst(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var r api.Receipt
	if err := w.As("bob", api.OpSystemControlRestart, api.Empty{}, &r); err == nil {
		t.Fatal("an account of the user role restarted the control service")
	}
	if err := w.UnitFiles.FS.WriteFile("/etc/systemd/system/"+world.ControlUnit, []byte("[Service]\nExecStart=/usr/local/bin/airctl ctl-service\n"), 0o644, 0, 0); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpSystemControlRestart, api.Empty{}, &r)
	if r.OpID == "" || r.Unit != world.ControlUnit {
		t.Fatalf("receipt %+v", r)
	}
	waitFor(t, "the restart", func() bool { return slices.Contains(w.Units.CallLog(), "restart "+world.ControlUnit) })

	w.Units.FailOn[world.ControlUnit] = true
	w.Must("alice", api.OpSystemControlRestart, api.Empty{}, &r)
	waitFor(t, "the failure notification", func() bool {
		for _, n := range list(t, w, "alice") {
			if n.Topic == api.EventControlRestartFailed {
				return true
			}
		}
		return false
	})
}
