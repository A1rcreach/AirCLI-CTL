package plan

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Gateway is the machine module of the gateway, a fixed component of the
// daemon (not a registered service): its unit, program, configuration
// file, admin socket and account come from the daemon's configuration
// (Spec), never from the plan. Every step targets GatewayTarget.
//
//   - gateway.register checks the definition before anything is written:
//     the account exists, is a non-root system account, neither ops nor
//     the account of a registered service; the program's chain is root's.
//   - gateway.base writes the base unit the daemon renders (Spec.Base),
//     the program checked again first; an admin unit file is refused.
//   - gateway.dropin writes the CTL's drop-in, hardening only
//     (machine.CheckGatewayDropIn), on top of that base, and enables the
//     unit.
//   - gateway.base also writes the file the gateway starts from: the
//     fixed global block only (Runtime.Startup), no site.
//   - proxy.apply stores the site blocks in the daemon's state (no
//     secret), places the certificates they reference and loads them
//     (Placement); a gateway that is not running is started first. A
//     gateway that is not installed refuses it (AIR-NOT-INSTALLED).
//   - gateway.restart is receipt-first (Deferred): the plan commits as
//     the receipt and the restart follows the reply over D-Bus.
//   - gateway.uninstall is receipt-first too: its plan commits as the
//     receipt (the gateway checked installed); after the reply the four
//     steps below run as one journaled plan (Plans.Execute) keyed by the
//     receipt, rolled back whole on failure, with the outcome an event.
//   - uninstall, the reverse of install: gateway.sites.remove deletes the
//     stored sites and the placed certificates (a running gateway loads
//     its startup file first); gateway.stop stops and disables the unit;
//     gateway.dropin.remove and gateway.base.remove delete the drop-in,
//     then the base unit and the startup file. Every step backs up what
//     it deletes except the placed keys (never copied to disk: the undo
//     places them again from the sealed files).
type Gateway struct {
	Spec      *machine.Gateway // nil: no gateway configured
	Runtime   spi.GatewayRuntime
	Placement *Placement
	Files     spi.Files
	UnitFiles spi.UnitFiles
	Units     spi.UnitControl
	Directory spi.Directory
	Store     port.UnitOfWork[port.RegistryRepo]
	OpsUser   string
	// Env publishes the outcome of a restart (gateway.restarted /
	// gateway.restart_failed) or an uninstall (gateway.uninstalled /
	// gateway.uninstall_failed) and notifies a failure.
	Env module.Env
	// Plans runs the uninstall a gateway.uninstall receipt promised.
	Plans interface {
		Execute(ctx context.Context, p api.Plan) error
	}
}

// GatewayTarget is the only target of a gateway step: what it acts on is
// the daemon's configuration, never named by the plan.
const GatewayTarget = "gateway"

const (
	undoProxyReload = "plan.proxy.reload"
	// gatewayReady bounds the wait for a started gateway's admin API.
	gatewayReady = 15 * time.Second
	// maxSystemUID is the last system account uid (Debian's SYS_UID_MAX).
	maxSystemUID = 999
)

// Intents names the intents the module performs.
func (g *Gateway) Intents() []api.Intent {
	return []api.Intent{api.IntentGatewayRegister, api.IntentGatewayBase, api.IntentGatewayDropin, api.IntentProxyApply, api.IntentGatewayRestart,
		api.IntentGatewayUninstall, api.IntentGatewaySitesRemove, api.IntentGatewayStop, api.IntentGatewayDropinRemove, api.IntentGatewayBaseRemove}
}

// Check is the floor of a gateway step: the fixed target, no expect; a
// drop-in of hardening only; a proxy configuration of bounded site blocks
// only (no global options, no admin endpoint: the daemon fixes it).
func (g *Gateway) Check(s api.Step) error {
	if s.Target != GatewayTarget {
		return fmt.Errorf("%s: the target is %q", s.Intent, GatewayTarget)
	}
	if s.Expect != "" {
		return fmt.Errorf("%s carries no expect", s.Intent)
	}
	switch s.Intent {
	case api.IntentGatewayDropin:
		p, err := dropIn(s)
		if err != nil {
			return err
		}
		return machine.CheckGatewayDropIn(p.Content)
	case api.IntentProxyApply:
		var c api.ProxyApply
		if err := decodeStrict(s.Payload, &c); err != nil {
			return fmt.Errorf("proxy.apply: %v", err)
		}
		if len(c.Content) > api.ProxyMaxContent {
			return fmt.Errorf("proxy.apply: the configuration exceeds %d bytes", api.ProxyMaxContent)
		}
		if _, err := machine.CheckGatewaySites(c.Content); err != nil {
			return fmt.Errorf("proxy.apply: %v", err)
		}
		return nil
	}
	if len(s.Payload) != 0 {
		return fmt.Errorf("%s takes no payload", s.Intent)
	}
	return nil
}

// Run performs one gateway step.
func (g *Gateway) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	if g.Spec == nil {
		return nil, fault.New(fault.Unsupported, "the gateway is not configured (gateway section of the daemon configuration)")
	}
	switch s.Intent {
	case api.IntentGatewayRegister:
		if err := g.account(ctx); err != nil {
			return nil, err
		}
		return nil, g.program()
	case api.IntentGatewayBase:
		return g.base(ctx, op)
	case api.IntentGatewayDropin:
		return g.dropIn(ctx, op, s)
	case api.IntentProxyApply:
		return g.apply(ctx, op, s)
	case api.IntentGatewaySitesRemove:
		return g.sitesRemove(ctx, op)
	case api.IntentGatewayStop:
		return nil, g.stop(ctx, op)
	case api.IntentGatewayDropinRemove:
		return g.dropInRemove(ctx, op)
	case api.IntentGatewayBaseRemove:
		return g.baseRemove(ctx, op)
	default: // gateway.restart, gateway.uninstall: After acts once the reply is out
		return nil, g.installed()
	}
}

// sitesRemove deletes the stored sites and the placed certificates; the
// undo restores the sites file and places and loads it again.
func (g *Gateway) sitesRemove(ctx context.Context, op *journal.Op) ([]machine.Owned, error) {
	file := g.Placement.Layout.GatewaySites()
	restore, err := op.BackupFile(file)
	if err != nil {
		return nil, err
	}
	if err := op.Undo(ctx, journal.NewStep(undoProxyReload, ""), restore); err != nil {
		return nil, err
	}
	if err := g.Files.Remove(file); err != nil && !notExist(err) {
		return nil, err
	}
	return []machine.Owned{machine.Removed(machine.KindProxyConfig, file)}, g.Placement.Clear(ctx)
}

// stop stops and disables the gateway unit; the undo enables and starts
// it again as it was.
func (g *Gateway) stop(ctx context.Context, op *journal.Op) error {
	unit := g.Spec.Unit
	st, err := g.Units.Status(ctx, unit)
	if err != nil {
		return err
	}
	if st.UnitFileState == "enabled" {
		if err := op.Undo(ctx, journal.NewStep(undoUnitEnable, unit)); err != nil {
			return err
		}
	}
	if st.ActiveState == "active" || st.ActiveState == "reloading" || st.ActiveState == "activating" {
		if err := op.Undo(ctx, journal.NewStep(undoUnitStart, unit)); err != nil {
			return err
		}
	}
	if _, err := g.Units.Stop(ctx, unit); err != nil {
		return err
	}
	return g.Units.Disable(ctx, unit)
}

// dropInRemove deletes the hardening drop-in (and its directory once
// empty); the undo restores it.
func (g *Gateway) dropInRemove(ctx context.Context, op *journal.Op) ([]machine.Owned, error) {
	file := g.UnitFiles.DropInPath(g.Spec.Unit)
	restore, err := op.BackupFile(file)
	if err != nil {
		return nil, err
	}
	if err := op.Undo(ctx, journal.NewStep(undoDaemonReload, ""), restore, journal.NewStep(undoDropInDir, path.Dir(file))); err != nil {
		return nil, err
	}
	if err := g.Files.Remove(file); err != nil && !notExist(err) {
		return nil, err
	}
	if err := g.Files.RemoveEmptyDir(path.Dir(file)); err != nil && !notExist(err) {
		return nil, err
	}
	return []machine.Owned{machine.Removed(machine.KindDropIn, file)}, g.Units.DaemonReload(ctx)
}

// baseRemove deletes the base unit (only airctl's) and the startup file;
// the undo restores both.
func (g *Gateway) baseRemove(ctx context.Context, op *journal.Op) ([]machine.Owned, error) {
	file := g.basePath()
	cur, _, err := g.Files.ReadFile(file, 1<<20)
	if err != nil && !notExist(err) {
		return nil, err
	}
	if cur != nil && !strings.HasPrefix(string(cur), machine.BaseMarker) {
		return nil, fault.New(fault.Conflict, "%s is not airctl's base unit (an administrator's unit file): left alone", file)
	}
	restore, err := op.BackupFile(file)
	if err != nil {
		return nil, err
	}
	restoreStartup, err := op.BackupFile(g.Runtime.ConfigPath())
	if err != nil {
		return nil, err
	}
	if err := op.Undo(ctx, journal.NewStep(undoDaemonReload, ""), restore, restoreStartup); err != nil {
		return nil, err
	}
	for _, f := range []string{file, g.Runtime.ConfigPath()} {
		if err := g.Files.Remove(f); err != nil && !notExist(err) {
			return nil, err
		}
	}
	return []machine.Owned{machine.Removed(machine.KindBaseUnit, file), machine.Removed(machine.KindProxyConfig, g.Runtime.ConfigPath())}, g.Units.DaemonReload(ctx)
}

// After is the restart of a gateway.restart step, run once the receipt is
// out (the console route itself goes through the gateway).
func (g *Gateway) After(s api.Step, opID string) (func(ctx context.Context), bool) {
	if g.Spec == nil {
		return nil, false
	}
	switch s.Intent {
	case api.IntentGatewayRestart:
		return g.restart().After(opID), true
	case api.IntentGatewayUninstall:
		return func(ctx context.Context) { g.uninstall(ctx, opID) }, true
	}
	return nil, false
}

// Outcomes are the events reporting a restart or an uninstall.
func (g *Gateway) Outcomes(s api.Step) []string {
	if s.Intent == api.IntentGatewayUninstall {
		return []string{api.EventGatewayUninstalled, api.EventGatewayUninstallFailed}
	}
	return g.restart().Outcomes(nil)
}

// Interrupted reports a restart or an uninstall a crash stopped after
// its receipt: a restart never ran; an uninstall never started (work ""),
// or recovery rolled it back, or it committed and only its report was
// lost. A failure notifies the administrators like any other.
func (g *Gateway) Interrupted(ctx context.Context, s api.Step, opID, work string) {
	if s.Intent != api.IntentGatewayUninstall {
		g.restart().Interrupted(ctx, nil, opID)
		return
	}
	unit := g.Spec.Unit
	if work == journal.Committed {
		g.Env.Events.Publish(ctx, api.EventGatewayUninstalled, unit, opID)
		return
	}
	why := "the daemon stopped before carrying it out; nothing was changed"
	if work != "" {
		why = "the daemon stopped while carrying it out; it was rolled back, nothing was changed"
	}
	g.Env.Events.Publish(ctx, api.EventGatewayUninstallFailed, unit, opID)
	g.Env.Notify(ctx, notify.Draft{Topic: api.EventGatewayUninstallFailed, Severity: notify.Error, Subject: unit, Title: "gateway uninstall failed",
		Audience: notify.Audience{Kind: notify.Admins}, Body: "uninstall of " + unit + " (operation " + opID + "): " + why})
}

// restart is the gateway's receipt-first restart.
func (g *Gateway) restart() module.SelfRestart {
	return module.SelfRestart{Env: g.Env, Units: g.Units, Unit: g.Spec.Unit, Event: "gateway", Title: "gateway restart failed", Retry: "airctl gateway restart"}
}

// uninstall runs the uninstall a receipt promised as one plan keyed by
// the receipt's operation (a second run finds the key and does nothing);
// a failure was rolled back whole: the event and a notification say so.
func (g *Gateway) uninstall(ctx context.Context, opID string) {
	unit := g.Spec.Unit
	p := api.Plan{RequestID: opID, Key: WorkKey(opID), Subject: GatewayTarget, Steps: []api.Step{
		{Intent: api.IntentGatewaySitesRemove, Target: GatewayTarget}, {Intent: api.IntentGatewayStop, Target: GatewayTarget},
		{Intent: api.IntentGatewayDropinRemove, Target: GatewayTarget}, {Intent: api.IntentGatewayBaseRemove, Target: GatewayTarget}}}
	err := g.Plans.Execute(ctx, p)
	if err == nil {
		g.Env.Events.Publish(ctx, api.EventGatewayUninstalled, unit, opID)
		return
	}
	g.Env.Events.Publish(ctx, api.EventGatewayUninstallFailed, unit, opID)
	g.Env.Notify(ctx, notify.Draft{Topic: api.EventGatewayUninstallFailed, Severity: notify.Error, Subject: unit, Title: "gateway uninstall failed",
		Audience: notify.Audience{Kind: notify.Admins}, Body: "uninstall of " + unit + " (operation " + opID + ") failed and was rolled back; the gateway is installed as before: " + err.Error()})
}

// account holds the gateway's account to its rule.
func (g *Gateway) account(ctx context.Context) error {
	name := g.Spec.User
	u, err := g.Directory.User(name)
	if err != nil {
		return fault.New(fault.Unsafe, "gateway account %s: %v", name, err)
	}
	if u.UID == 0 || u.UID > maxSystemUID || name == g.OpsUser {
		return fault.New(fault.Unsafe, "gateway account %s must be a non-root system account other than %s (uid %d)", name, g.OpsUser, u.UID)
	}
	var regs []machine.Service
	if err := g.Store.Read(ctx, func(tx port.RegistryRepo) error {
		regs, err = tx.Registrations()
		return err
	}); err != nil {
		return err
	}
	for _, r := range regs {
		if r.RunUser == name {
			return fault.New(fault.Unsafe, "gateway account %s is the account of the registered service %s", name, r.Name)
		}
	}
	return nil
}

// program holds the gateway program to its trust rule.
func (g *Gateway) program() error {
	if err := machine.CheckTrustedProgram(g.Spec.Program, g.Files.Lstat); err != nil {
		return fault.New(fault.Unsafe, "gateway.program: %v", err)
	}
	return nil
}

func (g *Gateway) basePath() string { return path.Join(g.UnitFiles.Dir(), g.Spec.Unit) }

// base writes the base unit; the undo restores the previous one (none:
// removed) and reloads.
func (g *Gateway) base(ctx context.Context, op *journal.Op) ([]machine.Owned, error) {
	if err := g.program(); err != nil {
		return nil, err
	}
	file := g.basePath()
	cur, _, err := g.Files.ReadFile(file, 1<<20)
	if err != nil && !notExist(err) {
		return nil, err
	}
	if cur != nil && !strings.HasPrefix(string(cur), machine.BaseMarker) {
		return nil, fault.New(fault.Conflict, "%s is not airctl's base unit (an administrator's unit file): the gateway unit is the daemon's own", file)
	}
	restore, err := op.BackupFile(file)
	if err != nil {
		return nil, err
	}
	if err := op.Undo(ctx, journal.NewStep(undoDaemonReload, ""), restore); err != nil {
		return nil, err
	}
	text := g.Spec.Base()
	if err := g.Files.WriteFile(file, text, 0o644, 0, 0); err != nil {
		return nil, err
	}
	startup := g.Runtime.Startup()
	restoreStartup, err := op.BackupFile(g.Runtime.ConfigPath())
	if err != nil {
		return nil, err
	}
	if err := op.Undo(ctx, restoreStartup); err != nil {
		return nil, err
	}
	if err := g.Runtime.Install(startup); err != nil {
		return nil, err
	}
	return []machine.Owned{machine.Wrote(machine.KindBaseUnit, file, "", text), machine.Wrote(machine.KindProxyConfig, g.Runtime.ConfigPath(), "", startup)}, g.Units.DaemonReload(ctx)
}

// dropIn writes the hardening drop-in on top of the daemon's base unit,
// checks the unit loads and enables it.
func (g *Gateway) dropIn(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	p, err := dropIn(s)
	if err != nil {
		return nil, err
	}
	if err := machine.CheckGatewayDropIn(p.Content); err != nil {
		return nil, fault.New(fault.Unsafe, "gateway drop-in: %v", err)
	}
	if err := g.baseCurrent(); err != nil {
		return nil, err
	}
	unit := g.Spec.Unit
	if err := g.UnitFiles.Verify(ctx, unit, "", []byte(p.Content)); err != nil {
		return nil, fault.New(fault.Invalid, "gateway drop-in does not verify: %v", err)
	}
	file := g.UnitFiles.DropInPath(unit)
	restore, err := op.BackupFile(file)
	if err != nil {
		return nil, err
	}
	if err := op.Undo(ctx, journal.NewStep(undoDaemonReload, ""), restore, journal.NewStep(undoDropInDir, path.Dir(file))); err != nil {
		return nil, err
	}
	if err := g.UnitFiles.Write(unit, []byte(p.Content), false); err != nil {
		return nil, err
	}
	if err := g.Units.DaemonReload(ctx); err != nil {
		return nil, err
	}
	st, err := g.Units.Status(ctx, unit)
	if err != nil {
		return nil, err
	}
	if st.LoadState != "loaded" {
		return nil, fault.New(fault.Unit, "unit %s did not load (%s)", unit, st.LoadState)
	}
	if err := op.Undo(ctx, journal.NewStep(undoUnitDisable, unit)); err != nil {
		return nil, err
	}
	if err := g.Units.Enable(ctx, unit); err != nil {
		return nil, err
	}
	return []machine.Owned{machine.Wrote(machine.KindDropIn, file, "", []byte(p.Content))}, nil
}

// baseCurrent fails unless the base unit is the one the configuration
// renders now.
func (g *Gateway) baseCurrent() error {
	cur, _, err := g.Files.ReadFile(g.basePath(), 1<<20)
	if notExist(err) {
		return fault.New(fault.NotInstalled, "the gateway is not installed (run gateway install)")
	}
	if err != nil {
		return err
	}
	if string(cur) != string(g.Spec.Base()) {
		return fault.New(fault.NotInstalled, "the gateway's base unit does not match the daemon configuration (run gateway install)")
	}
	return nil
}

// installed fails unless the base unit is current and the drop-in is
// there.
func (g *Gateway) installed() error {
	if err := g.baseCurrent(); err != nil {
		return err
	}
	if _, _, err := g.UnitFiles.Read(g.Spec.Unit); errors.Is(err, fault.NotFound) {
		return fault.New(fault.NotInstalled, "the gateway has no drop-in (run gateway install)")
	} else if err != nil {
		return err
	}
	return nil
}

// active reports whether the gateway runs.
func (g *Gateway) active(ctx context.Context) (bool, error) {
	st, err := g.Units.Status(ctx, g.Spec.Unit)
	if err != nil {
		return false, err
	}
	return st.ActiveState == "active" || st.ActiveState == "reloading", nil
}

// apply records the undo, stores the site blocks and has Placement place
// their certificates and load them; a gateway that is not running is
// started from its startup file first (the undo stops it again).
func (g *Gateway) apply(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	if err := g.installed(); err != nil {
		return nil, err
	}
	var c api.ProxyApply
	if err := decodeStrict(s.Payload, &c); err != nil {
		return nil, err
	}
	running, err := g.active(ctx)
	if err != nil {
		return nil, err
	}
	file := g.Placement.Layout.GatewaySites()
	restore, err := op.BackupFile(file)
	if err != nil {
		return nil, err
	}
	// replayed in reverse: the file comes back first, then it is placed
	// and loaded again
	if err := op.Undo(ctx, journal.NewStep(undoProxyReload, ""), restore); err != nil {
		return nil, err
	}
	if err := g.Files.WriteFile(file, []byte(c.Content), 0o600, 0, 0); err != nil {
		return nil, err
	}
	owned := []machine.Owned{machine.Wrote(machine.KindProxyConfig, file, "", []byte(c.Content))}
	if !running {
		if err := op.Undo(ctx, journal.NewStep(undoUnitStop, g.Spec.Unit)); err != nil {
			return nil, err
		}
		if _, err := g.Units.Start(ctx, g.Spec.Unit); err != nil {
			return nil, err
		}
		if err := g.ready(ctx); err != nil {
			return nil, err
		}
	}
	return owned, g.Placement.Place(ctx, []byte(c.Content))
}

// ready waits for a started gateway's admin API.
func (g *Gateway) ready(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, gatewayReady)
	defer cancel()
	for {
		err := g.Runtime.Validate(ctx, g.Runtime.Startup())
		if err == nil || fault.KindOf(err) != fault.Unit {
			return err
		}
		select {
		case <-ctx.Done():
			return fault.New(fault.Unit, "%s started but its admin API does not answer: %v", g.Spec.Unit, err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// RegisterCompensators registers the placement and load of the restored
// site blocks, when the gateway runs (a stopped one has nothing loaded).
func (g *Gateway) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoProxyReload, func(ctx context.Context, _ string) error {
		if g.Spec == nil {
			return nil
		}
		if running, err := g.active(ctx); err != nil || !running {
			return err
		}
		sites, err := g.Placement.Sites()
		if err != nil {
			return err
		}
		return g.Placement.Place(ctx, sites)
	})
}

// notExist reports a missing file.
func notExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, fault.NotFound)
}
