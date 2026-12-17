package module

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Collected is one runtime object as the collection layer reads it: the
// runtime's own report, its vital signs and the host paths it uses. Each
// runtime's backend is its collection adapter (spi.VitalsReporter,
// spi.PathReporter); a backend without one reports none of that part.
type Collected struct {
	Observation spi.Observation
	Vitals      spi.Vitals
	Paths       []spi.HostPath
}

// Collect observes a service's runtime object and reads it through its
// runtime's collection adapters: the one place the monitor's scan and
// health check and the control plane's time series (state.collect) read
// an object, whatever its runtime.
func Collect(ctx context.Context, obs spi.Observers, r machine.Ref) (Collected, error) {
	o, err := obs.Observer(spi.RuntimeKind(r.Kind))
	if err != nil {
		return Collected{}, err
	}
	ob, err := o.Observe(ctx, BackendRef(r))
	if err != nil {
		return Collected{}, err
	}
	c := Collected{Observation: ob}
	if vr, ok := o.(spi.VitalsReporter); ok {
		c.Vitals = vr.Vitals(ob)
	}
	if pr, ok := o.(spi.PathReporter); ok {
		c.Paths = pr.ObservedPaths(ob)
	}
	return c, nil
}
