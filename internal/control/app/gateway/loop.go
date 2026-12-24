package gateway

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Placement loop timing: a trigger waits Debounce of quiet before the
// pass runs (later triggers restart the wait and merge into one); a
// failed pass doubles the wait of the next one, from FailBackoff up to
// MaxFailBackoff, so a gateway in a restart loop never makes a retry
// storm; a success resets it.
const (
	Debounce                = time.Second
	FailBackoff             = 2 * time.Second
	MaxFailBackoff          = 5 * time.Minute
	supervisorReportTimeout = 10 * time.Second
)

// Run is the placement loop, until ctx ends. A pass converges the
// gateway's running generation on the configuration that last passed
// (gateway_applied) when it is not the generation the last success
// loaded: a new generation runs only its startup configuration.
// Triggers: the control service's start (a pass at once), a generation that
// became ready (Started: the first one, or one the supervisor started
// after the previous ended) and CertChanged (a certificate installed:
// placed even for the same generation). A load starts no generation: a
// pass never triggers itself.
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

// Started is the supervisor's report that generation gen (process pid)
// of the gateway is ready: an event, and a pass for it.
func (m *Module) Started(gen uint64, pid int) {
	ctx, cancel := context.WithTimeout(context.Background(), supervisorReportTimeout)
	defer cancel()
	m.publish(ctx, api.EventGatewayProcessStarted, "gateway", strconv.FormatUint(gen, 10))
	m.logger().Info("gateway process ready", "generation", gen, "pid", pid)
	m.kick(false)
}

// Exited is the supervisor's report that the ready generation gen ended
// (the supervisor starts the next one after its backoff): an event and
// the administrators' notification.
func (m *Module) Exited(gen uint64, pid int, status string) {
	ctx, cancel := context.WithTimeout(context.Background(), supervisorReportTimeout)
	defer cancel()
	m.publish(ctx, api.EventGatewayProcessExited, "gateway", status)
	m.logger().Error("gateway process ended", "generation", gen, "pid", pid, "status", status)
	m.notify(ctx, api.EventGatewayProcessExited, dn.Error, "generation", strconv.FormatInt(int64(gen), 10), "pid", strconv.Itoa(pid), "status", status,
		"backoff_min", api.DurationArg(time.Second), "backoff_max", api.DurationArg(MaxFailBackoff))
}

// Failed is the supervisor's report that generation gen could not be
// started or did not become ready: an event and the administrators'
// notification naming the cause (a kernel without the sandbox among
// them: the program never runs unconfined).
func (m *Module) Failed(gen uint64, err error, retry time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), supervisorReportTimeout)
	defer cancel()
	m.publish(ctx, api.EventGatewayProcessFailed, "gateway", kindOf(err))
	m.logger().Error("gateway process failed", "generation", gen, "err", err, "retry_after", retry)
	m.notify(ctx, api.EventGatewayProcessFailed, dn.Error, "error", err.Error(), "retry", api.DurationArg(retry))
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

// loaded records the generation that runs what converge loaded.
func (m *Module) loaded(g port.GatewayGeneration) {
	m.lm.Lock()
	m.placedGen = g.Number
	m.lm.Unlock()
}

// pass converges on what last passed when the gateway runs a generation
// not loaded yet (or force); a failure only lengthens the next wait (what
// failed was rolled back by converge).
func (m *Module) pass(ctx context.Context, force bool) {
	if m.Process == nil {
		return
	}
	g, ok := m.Process.Current()
	if !ok {
		return
	}
	m.lm.Lock()
	placed := m.placedGen
	m.lm.Unlock()
	if !force && g.Number == placed {
		return
	}
	var sites []dgw.Site
	err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		sites, ok, err = r.Applied()
		return err
	})
	if err == nil && !ok {
		return // nothing applied yet: the startup configuration is all there is
	}
	if err == nil {
		err = m.converge(ctx, g, sites)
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
		m.publish(ctx, api.EventGatewayPlacementFailed, "gateway", kindOf(err))
		var le loadError
		if first && !errors.As(err, &le) { // a load failure was notified by converge
			m.notify(ctx, api.EventGatewayPlacementFailed, dn.Error, "error", err.Error(), "backoff_max", MaxFailBackoff.String())
		}
	case recovered:
		m.publish(ctx, api.EventGatewayPlacementRecovered, "gateway", "")
	}
}

func (m *Module) logger() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.New(slog.DiscardHandler)
}
