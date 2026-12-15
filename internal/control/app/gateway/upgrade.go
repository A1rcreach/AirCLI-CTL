package gateway

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Gate makes generation g of a handover (the gateway program's file was
// replaced) ready to take over: what last passed (gateway_applied, with
// the current placement of gateway_placed placed again under the same
// targets) is loaded into it and health-checked on its own address while
// the old generation keeps serving; commit then makes g current, under
// the lock every apply and placement pass takes, so none of them reaches
// the old generation afterwards. Nothing applied yet: the startup
// configuration is all g runs. A failure leaves ctl.db and the old
// generation alone (the supervisor stops g).
func (m *Module) Gate(ctx context.Context, g port.GatewayGeneration, commit func()) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var sites []dgw.Site
	var placed []port.GatewayPlaced
	var ok bool
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		if sites, ok, err = r.Applied(); err != nil {
			return err
		}
		placed, err = r.ListPlaced()
		return err
	}); err != nil {
		return err
	}
	if ok {
		h, err := m.Machine.Host(ctx)
		if err != nil {
			return err
		}
		var refs []port.GatewayPlaced
		for _, p := range placed {
			refs = append(refs, port.GatewayPlaced{Name: p.Name, Current: p.Current})
		}
		if err := m.attempt(ctx, g, h.PlacementRoot, sites, refs); err != nil {
			return err
		}
	}
	commit()
	m.loaded(g)
	return nil
}

// Upgraded is the supervisor's report that generation gen (process pid)
// took over from old after the program's file was replaced: an event and
// the administrators' notification (info).
func (m *Module) Upgraded(old, gen uint64, pid int) {
	ctx := context.Background()
	m.publish(ctx, api.EventGatewayUpgraded, "gateway", fmt.Sprintf("%d->%d", old, gen))
	m.logger().Info("gateway upgraded", "old", old, "generation", gen, "pid", pid)
	m.notify(ctx, api.EventGatewayUpgraded, dn.Info, "gateway upgraded",
		fmt.Sprintf("the replaced gateway program took over: generation %d (pid %d) serves instead of generation %d", gen, pid, old))
}

// UpgradeFailed is the supervisor's report that generation gen did not
// take over (it was stopped): an event and the administrators'
// notification; old keeps serving, and the same file is not tried again.
func (m *Module) UpgradeFailed(old, gen uint64, err error) {
	ctx := context.Background()
	m.publish(ctx, api.EventGatewayUpgradeFailed, "gateway", kindOf(err))
	m.logger().Error("gateway upgrade failed", "old", old, "generation", gen, "err", err)
	m.notify(ctx, api.EventGatewayUpgradeFailed, dn.Error, "gateway upgrade failed",
		fmt.Sprintf("the replaced gateway program did not take over: %v; generation %d keeps serving. Fix or put back the program file: a change of it is tried again", err, old))
}
