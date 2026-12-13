package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
)

// Placement loop timing: a trigger waits Debounce of quiet before the
// pass runs (later triggers restart the wait and merge into one); a
// failed pass doubles the wait of the next one, from FailBackoff up to
// MaxFailBackoff, so a gateway in a restart loop never makes a retry
// storm; a success resets it.
const (
	Debounce       = time.Second
	FailBackoff    = 2 * time.Second
	MaxFailBackoff = 5 * time.Minute
)

// Run is the placement loop, until ctx ends. A pass converges the gateway
// on the configuration that last passed (gateway_applied) when it is
// active and its main process is not the one the last success loaded: a
// new process runs only its startup configuration, and systemd removed
// the placed files with its runtime directory. Triggers: the CTL
// service's start (a pass at once), the daemon's event that the gateway
// unit became active (UnitEvent: boot, automatic restart,
// gateway.restart, an admin's start; the daemon subscribes to the unit
// signals again after losing the bus) and CertChanged (a certificate
// installed: placed even for the same process). A load changes no unit
// state: a pass never triggers itself.
func (m *Module) Run(ctx context.Context) {
	timer := time.NewTimer(0)
	force := false
	kick := m.kicks()
	for {
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case f := <-kick:
			force = force || f
			timer.Reset(m.wait())
		case <-timer.C:
			m.pass(ctx, force)
			force = false
		}
	}
}

// UnitEvent is the feed handler of the daemon's unit.state_changed events: the
// gateway unit becoming active asks for a pass.
func (m *Module) UnitEvent(ctx context.Context, e api.Event, _ string) error {
	if e.Kind != api.EventUnitState || !strings.HasPrefix(e.Data, "active/") {
		return nil
	}
	if u, err := m.unit(ctx); err != nil || u != e.Subject {
		return nil
	}
	m.kick(false)
	return nil
}

// CertChanged asks for a pass, even for the process placed last, after
// certificate name was installed (control/app/cert).
func (m *Module) CertChanged(string) { m.kick(true) }

// kick asks for a pass soon; requests arriving while one is pending
// merge. It never blocks.
func (m *Module) kick(force bool) {
	select {
	case m.kicks() <- force:
	default:
		if force { // a pending plain request becomes a forced one
			select {
			case <-m.kicks():
			default:
			}
			select {
			case m.kicks() <- true:
			default:
			}
		}
	}
}

func (m *Module) kicks() chan bool {
	m.once.Do(func() { m.kickc = make(chan bool, 1) })
	return m.kickc
}

// wait is the delay before the next pass: the debounce, or the backoff
// after failures when longer.
func (m *Module) wait() time.Duration {
	m.lm.Lock()
	defer m.lm.Unlock()
	d := m.Debounce
	if d <= 0 {
		d = Debounce
	}
	return max(d, m.backoff)
}

// loaded records the main process that runs what converge loaded.
func (m *Module) loaded(ctx context.Context) {
	st, err := m.state(ctx)
	if err != nil {
		return
	}
	m.lm.Lock()
	m.placedPID = st.MainPID
	m.lm.Unlock()
}

func (m *Module) state(ctx context.Context) (api.UnitFact, error) {
	u, err := m.unit(ctx)
	if err != nil {
		return api.UnitFact{}, err
	}
	st, err := m.Machine.UnitState(ctx, api.StateUnitsParams{Units: []string{u}})
	if err != nil {
		return api.UnitFact{}, err
	}
	if len(st.Units) != 1 {
		return api.UnitFact{}, fmt.Errorf("gateway unit %s: no state", u)
	}
	return st.Units[0], nil
}

// pass converges on what last passed when the gateway runs a process not
// loaded yet (or force); a failure only lengthens the next wait (what
// failed was rolled back by converge).
func (m *Module) pass(ctx context.Context, force bool) {
	st, err := m.state(ctx)
	if err != nil || st.ActiveState != "active" {
		return
	}
	m.lm.Lock()
	placed := m.placedPID
	m.lm.Unlock()
	if !force && st.MainPID == placed {
		return
	}
	var sites []dgw.Site
	var ok bool
	if err = m.Store.Read(ctx, func(r Repo) error {
		var err error
		sites, ok, err = r.Applied()
		return err
	}); err == nil && !ok {
		return // nothing applied yet: the startup configuration is all there is
	}
	if err == nil {
		err = m.converge(ctx, sites)
	}
	m.lm.Lock()
	first, recovered := err != nil && !m.failing, err == nil && m.failing
	m.failing = err != nil
	if err != nil {
		m.backoff = min(max(2*m.backoff, FailBackoff), MaxFailBackoff)
	} else {
		m.backoff = 0
	}
	retry := m.backoff
	m.lm.Unlock()
	switch {
	case err != nil:
		m.logger().Error("gateway placement pass failed", "err", err, "retry_after", retry)
		m.publish(ctx, api.EventGatewayPlacementFailed, st.Unit, kindOf(err))
		var le loadError
		if first && !errors.As(err, &le) { // a load failure was notified by converge
			m.notify(ctx, api.EventGatewayPlacementFailed, dn.Error, "gateway certificate placement failed",
				fmt.Sprintf("%v; the placement is retried on the next unit start or certificate change (backoff up to %s)", err, MaxFailBackoff))
		}
	case recovered:
		m.publish(ctx, api.EventGatewayPlacementRecovered, st.Unit, "")
	}
}

func (m *Module) logger() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.New(slog.DiscardHandler)
}
