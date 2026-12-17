package systemd

import "github.com/A1rcreach/AirCLI-CTL/internal/spi"

var _ spi.VitalsReporter = (*Backend)(nil)

// Vitals implements spi.VitalsReporter: a unit's active and sub state,
// its NRestarts and main process; it runs while active.
func (b *Backend) Vitals(o spi.Observation) spi.Vitals {
	n := o.Native.Systemd
	if !o.Present || n == nil {
		return spi.Vitals{}
	}
	v := spi.Vitals{State: n.ActiveState + "/" + n.SubState, Restarts: n.NRestarts, PID: n.MainPID, Desired: 1}
	if n.ActiveState == "active" {
		v.Running = 1
	}
	return v
}
