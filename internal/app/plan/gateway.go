package plan

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Gateway is the machine module of the gateway, a fixed component of the
// daemon (not a registered service): its unit, program, startup file,
// runtime directory, account and group come from the daemon's
// configuration (Spec), never from the plan. The daemon neither reads
// nor loads the gateway's configuration: the CTL service renders it and
// drives the program's management interface itself. Every step targets
// GatewayTarget.
//
//   - gateway.register checks the definition before anything is written:
//     the account exists, is a non-root system account, neither ops nor
//     the account of a registered service; the program's chain is root's.
//   - gateway.base writes the base unit the daemon renders (Spec.Base),
//     the program checked again first; an admin unit file is refused.
//   - gateway.base also writes the file the gateway starts from, the
//     content the CTL service rendered (api.GatewayBase), atomically and
//     owned like its directory (the gateway account's).
//   - gateway.dropin writes the CTL's drop-in, hardening and the
//     configured group only (machine.CheckGatewayDropIn), on top of that
//     base, enables the unit and starts it.
//   - gateway.restart is receipt-first (Deferred): the plan commits as
//     the receipt and the restart follows the reply over D-Bus.
//   - gateway.uninstall is receipt-first too: its plan commits as the
//     receipt (the gateway checked installed); after the reply the four
//     steps below run as one journaled plan (Plans.Execute) keyed by the
//     receipt, rolled back whole on failure, with the outcome an event.
//   - uninstall, the reverse of install: gateway.stop stops and disables
//     the unit (systemd removes its runtime directory, the placed
//     certificates with it); gateway.dropin.remove and
//     gateway.base.remove delete the drop-in, then the base unit and the
//     startup file. Every step backs up what it deletes.
type Gateway struct {
	Spec      *machine.Gateway // nil: no gateway configured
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
	// maxSystemUID is the last system account uid (Debian's SYS_UID_MAX).
	maxSystemUID = 999
)

// Intents names the intents the module performs.
func (g *Gateway) Intents() []api.Intent {
	return []api.Intent{api.IntentGatewayRegister, api.IntentGatewayBase, api.IntentGatewayDropin, api.IntentGatewayRestart,
		api.IntentGatewayUninstall, api.IntentGatewayStop, api.IntentGatewayDropinRemove, api.IntentGatewayBaseRemove}
}

// Check is the floor of a gateway step: the fixed target, no expect; a
// drop-in of hardening and the group only; a bounded startup file.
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
		group := ""
		if g.Spec != nil {
			group = g.Spec.Group
		}
		return machine.CheckGatewayDropIn(p.Content, group)
	case api.IntentGatewayBase:
		_, err := baseConfig(s)
		return err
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
		return g.base(ctx, op, s)
	case api.IntentGatewayDropin:
		return g.dropIn(ctx, op, s)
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
	restoreStartup, err := op.BackupFile(g.Spec.Config)
	if err != nil {
		return nil, err
	}
	if err := op.Undo(ctx, journal.NewStep(undoDaemonReload, ""), restore, restoreStartup); err != nil {
		return nil, err
	}
	for _, f := range []string{file, g.Spec.Config} {
		if err := g.Files.Remove(f); err != nil && !notExist(err) {
			return nil, err
		}
	}
	return []machine.Owned{machine.Removed(machine.KindBaseUnit, file), machine.Removed(machine.KindProxyConfig, g.Spec.Config)}, g.Units.DaemonReload(ctx)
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
	g.Env.Notify(ctx, api.NotifyDraft{Topic: api.EventGatewayUninstallFailed, Severity: api.NotifyError, Subject: unit, Title: "gateway uninstall failed",
		Audience: api.NotifyAudience{Kind: api.NotifyAdmins}, Body: "uninstall of " + unit + " (operation " + opID + "): " + why})
}

// restart is the gateway's receipt-first restart.
func (g *Gateway) restart() module.SelfRestart {
	return module.SelfRestart{Env: g.Env, Units: g.Units, Unit: g.Spec.Unit, Restarted: api.EventGatewayRestarted, RestartFailed: api.EventGatewayRestartFailed, Title: "gateway restart failed", Retry: "airctl gateway restart"}
}

// uninstall runs the uninstall a receipt promised as one plan keyed by
// the receipt's operation (a second run finds the key and does nothing);
// a failure was rolled back whole: the event and a notification say so.
func (g *Gateway) uninstall(ctx context.Context, opID string) {
	unit := g.Spec.Unit
	p := api.Plan{RequestID: opID, Key: WorkKey(opID), Subject: GatewayTarget, Steps: []api.Step{
		{Intent: api.IntentGatewayStop, Target: GatewayTarget},
		{Intent: api.IntentGatewayDropinRemove, Target: GatewayTarget}, {Intent: api.IntentGatewayBaseRemove, Target: GatewayTarget}}}
	err := g.Plans.Execute(ctx, p)
	if err == nil {
		g.Env.Events.Publish(ctx, api.EventGatewayUninstalled, unit, opID)
		return
	}
	g.Env.Events.Publish(ctx, api.EventGatewayUninstallFailed, unit, opID)
	g.Env.Notify(ctx, api.NotifyDraft{Topic: api.EventGatewayUninstallFailed, Severity: api.NotifyError, Subject: unit, Title: "gateway uninstall failed",
		Audience: api.NotifyAudience{Kind: api.NotifyAdmins}, Body: "uninstall of " + unit + " (operation " + opID + ") failed and was rolled back; the gateway is installed as before: " + err.Error()})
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
	if err := machine.CheckTrustedProgram(g.Spec.Program, module.Lstat(g.Files)); err != nil {
		return fault.New(fault.Unsafe, "gateway.program: %v", err)
	}
	return nil
}

func (g *Gateway) basePath() string { return path.Join(g.UnitFiles.Dir(), g.Spec.Unit) }

// baseConfig decodes the startup file of a gateway.base step.
func baseConfig(s api.Step) (api.GatewayBase, error) {
	var c api.GatewayBase
	if err := decodeStrict(s.Payload, &c); err != nil {
		return c, fmt.Errorf("gateway.base: %v", err)
	}
	if c.Config == "" || len(c.Config) > api.GatewayMaxConfig {
		return c, fmt.Errorf("gateway.base: the startup file must be 1 to %d bytes", api.GatewayMaxConfig)
	}
	return c, nil
}

// base writes the base unit and the startup file the CTL service
// rendered; the undo restores the previous ones (none: removed) and
// reloads.
func (g *Gateway) base(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	c, err := baseConfig(s)
	if err != nil {
		return nil, err
	}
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
	startup := []byte(c.Config)
	restoreStartup, err := op.BackupFile(g.Spec.Config)
	if err != nil {
		return nil, err
	}
	if err := op.Undo(ctx, restoreStartup); err != nil {
		return nil, err
	}
	if err := g.writeStartup(startup); err != nil {
		return nil, err
	}
	return []machine.Owned{machine.Wrote(machine.KindBaseUnit, file, "", text), machine.Wrote(machine.KindProxyConfig, g.Spec.Config, "", startup)}, g.Units.DaemonReload(ctx)
}

// writeStartup writes the startup file atomically with the owner of its
// directory, which must belong to the gateway account, not root: airctl
// only writes where the gateway itself is allowed to read.
func (g *Gateway) writeStartup(conf []byte) error {
	dir, err := g.Files.Stat(path.Dir(g.Spec.Config))
	if err != nil {
		return err
	}
	if !dir.IsDir || dir.UID == 0 {
		return fault.New(fault.Unsafe, "%s must be a directory owned by the gateway account", path.Dir(g.Spec.Config))
	}
	return g.Files.WriteFile(g.Spec.Config, conf, 0o640, int(dir.UID), int(dir.GID))
}

// dropIn writes the hardening drop-in on top of the daemon's base unit,
// checks the unit loads, enables it and starts it (from its startup
// file); the undo stops, disables and restores.
func (g *Gateway) dropIn(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	p, err := dropIn(s)
	if err != nil {
		return nil, err
	}
	if err := machine.CheckGatewayDropIn(p.Content, g.Spec.Group); err != nil {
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
	running, err := g.active(ctx)
	if err != nil {
		return nil, err
	}
	if !running {
		if err := op.Undo(ctx, journal.NewStep(undoUnitStop, unit)); err != nil {
			return nil, err
		}
		if _, err := g.Units.Start(ctx, unit); err != nil {
			return nil, err
		}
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

// notExist reports a missing file.
func notExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, fault.NotFound)
}

// RegisterCompensators: the undo uses the journal's file steps and the
// unit steps of plan.Units only.
func (g *Gateway) RegisterCompensators(*journal.Journal) {}
