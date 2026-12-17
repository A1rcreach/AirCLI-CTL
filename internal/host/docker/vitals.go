package docker

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

var _ spi.VitalsReporter = (*Backend)(nil)

// Vitals implements spi.VitalsReporter: a container's status and health
// and its engine restart count; a compose project's running members of
// all and the sum of their restarts.
func (b *Backend) Vitals(o spi.Observation) spi.Vitals {
	if !o.Present {
		return spi.Vitals{}
	}
	if n := o.Native.Docker; n != nil {
		v := spi.Vitals{State: n.Status, Restarts: uint32(max(n.RestartCount, 0)), Desired: 1}
		if n.Health != "" {
			v.State += "/" + n.Health
		}
		if n.Status == "running" {
			v.Running = 1
		}
		return v
	}
	if n := o.Native.Compose; n != nil {
		v := spi.Vitals{Desired: len(n.Members)}
		for _, m := range n.Members {
			if m.Status == "running" {
				v.Running++
			}
			v.Restarts += uint32(max(m.RestartCount, 0))
		}
		v.State = fmt.Sprintf("%d/%d running", v.Running, v.Desired)
		return v
	}
	return spi.Vitals{}
}
