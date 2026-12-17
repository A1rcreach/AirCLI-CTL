package kube

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

var _ spi.VitalsReporter = (*Backend)(nil)

// Vitals implements spi.VitalsReporter: a workload's ready pods of the
// replicas it asks for and the sum of its pods' restarts.
func (b *Backend) Vitals(o spi.Observation) spi.Vitals {
	n := o.Native.Kube
	if !o.Present || n == nil {
		return spi.Vitals{}
	}
	v := spi.Vitals{State: fmt.Sprintf("%d/%d ready", n.Ready, n.Replicas), Running: n.Ready, Desired: n.Replicas}
	for _, p := range n.Pods {
		v.Restarts += uint32(max(p.Restarts, 0))
	}
	return v
}
