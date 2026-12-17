package systemd

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// A unit's state, NRestarts and main process; it runs while active.
func TestVitals(t *testing.T) {
	var b Backend
	o := spi.Observation{Present: true, Native: spi.Native{Systemd: &spi.SystemdNative{ActiveState: "active", SubState: "running", NRestarts: 2, MainPID: 42}}}
	if v := b.Vitals(o); v != (spi.Vitals{State: "active/running", Restarts: 2, PID: 42, Running: 1, Desired: 1}) {
		t.Fatalf("%+v", v)
	}
	o.Native.Systemd.ActiveState = "failed"
	if v := b.Vitals(o); v.Running != 0 {
		t.Fatalf("%+v", v)
	}
}
