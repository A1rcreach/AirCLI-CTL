package system

import (
	"context"
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// MasterKey is the control service's master key on the machine: the sealed
// current and next keys and the CTL unit's drop-in that loads them.
type MasterKey struct {
	// Seal runs a cred.seal step (the plan's credential executor).
	Seal    StepRunner
	Files   spi.Files
	Owned   Ledger
	DropIn  string
	Current string
	Next    string
}

// StepRunner runs one plan step inside an operation.
type StepRunner interface {
	Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error)
}

// Ledger turns what an operation wrote into the owned change committed
// with it.
type Ledger interface {
	Record(objs ...machine.Owned) journal.Change
}

const undoCTLReload = "system.control.daemon-reload"

// ctlRekey starts a master key rotation: the host agent seals a fresh key as
// ctl-master-next, the drop-in loads both keys, and the control service
// restarts after the receipt. At its start the control service reseals every
// sealed row under the next key and asks for the promotion.
func (m *Module) ctlRekey(c *module.Call) (any, error) {
	k, unit := m.CTL.Key, m.CTL.Unit
	if unit == "" || k.DropIn == "" {
		return nil, fault.User(fault.Unsupported, "err.detail.host.control_service_configured_units_control", nil, "no control service is configured (units.control)")
	}
	if ok, err := k.Files.Exists(k.Next); err != nil {
		return nil, err
	} else if ok {
		return nil, fault.User(fault.Conflict, "err.detail.host.master_key_rotation_progress_completes_once", nil, "a master key rotation is in progress: it completes once the control service restarts (airctl system control restart)")
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSystemControlRekey), unit, c.Subject.UID, nil, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	payload, _ := json.Marshal(api.CredSeal{Generate: &api.CredGenerate{Bytes: api.CTLMasterKeySize}})
	wrote, err := k.Seal.Run(c.Ctx, op, api.Step{Intent: api.IntentCredSeal, Target: api.CTLMasterKeyOwner + "/" + api.CTLMasterKeyNext, Payload: payload})
	if err != nil {
		return fail(err)
	}
	if err := m.writeDropIn(c.Ctx, op, api.MasterKeyDropIn(k.Current, k.Next)); err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	return m.restartReceipt(c, op, api.Result("result.system.rekey_sealed", "unit", unit), k.Owned.Record(wrote...))
}

// ctlRekeyPromote makes the next key the current one: its ciphertext
// replaces the current file, the next file goes and the drop-in loads one
// key again; the control service restarts after the receipt. With no next key
// the promotion already happened (the control service checked that its
// records are sealed under the key it loaded) and the reply is success.
func (m *Module) ctlRekeyPromote(c *module.Call) (any, error) {
	k, unit := m.CTL.Key, m.CTL.Unit
	if unit == "" || k.DropIn == "" {
		return nil, fault.User(fault.Unsupported, "err.detail.host.control_service_configured_units_control", nil, "no control service is configured (units.control)")
	}
	ok, err := k.Files.Exists(k.Next)
	if err != nil {
		return nil, err
	}
	if !ok {
		return api.Receipt{Unit: unit, Text: api.Result("result.system.rekey_current")}, nil
	}
	next, _, err := k.Files.ReadFile(k.Next, 64<<10)
	if err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSystemControlRekeyPromote), unit, c.Subject.UID, nil, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	cur, err := op.BackupFile(k.Current)
	if err != nil {
		return fail(err)
	}
	nxt, err := op.BackupFile(k.Next)
	if err != nil {
		return fail(err)
	}
	if err := op.Undo(c.Ctx, cur, nxt); err != nil {
		return fail(err)
	}
	if err := k.Files.WriteFile(k.Current, next, layout.PrivateFileMode, 0, 0); err != nil {
		return fail(err)
	}
	if err := k.Files.Remove(k.Next); err != nil {
		return fail(err)
	}
	if err := m.writeDropIn(c.Ctx, op, api.MasterKeyDropIn(k.Current, "")); err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	return m.restartReceipt(c, op, api.Result("result.system.rekey_promoted", "unit", unit),
		k.Owned.Record(machine.Wrote(machine.KindCredFile, k.Current, "", next), machine.Removed(machine.KindCredFile, k.Next)))
}

// writeDropIn replaces the CTL unit's master key drop-in and reloads
// systemd; the undo restores the file, then reloads.
func (m *Module) writeDropIn(ctx context.Context, op *journal.Op, text string) error {
	k := m.CTL.Key
	restore, err := op.BackupFile(k.DropIn)
	if err != nil {
		return err
	}
	if err := op.Undo(ctx, journal.NewStep(undoCTLReload, ""), restore); err != nil {
		return err
	}
	if err := k.Files.WriteFile(k.DropIn, []byte(text), 0o644, 0, 0); err != nil {
		return err
	}
	return m.CTL.Units.DaemonReload(ctx)
}

// restartReceipt commits op as the receipt of the control service's restart,
// which follows the reply. The promise of the restart opens first: a
// crash after the receipt and before the restart is reported at recovery
// (control.restart_failed and a notification); the control service keeps running
// as it was and an administrator restarts it.
func (m *Module) restartReceipt(c *module.Call, op *journal.Op, text api.Text, changes ...journal.Change) (any, error) {
	unit := m.CTL.Unit
	promise, err := module.Promise(c.Ctx, m.Journal, op, Owner, unit, c.Subject.UID, op.Record().Type)
	if err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	if err := op.Commit(c.Ctx, changes...); err != nil {
		_ = promise.Abort(c.Ctx, err)
		return nil, op.Abort(c.Ctx, err)
	}
	return module.Receipt{Result: api.Receipt{OpID: op.ID(), Unit: unit, Text: text},
		Then: module.Keep(promise, op.Record().Type, m.restart().After(op.ID()))}, nil
}

// Owner names the system module as the owner of the control service restarts
// its receipts promise (module.Promise).
const Owner = "system"

// Promised settles the control service restarts receipts promised; the work
// is the receipt's op.
func (m *Module) Promised() module.Promised { return promised{m} }

type promised struct{ m *Module }

func (p promised) Outcomes(work json.RawMessage) []string { return p.m.restart().Outcomes(work) }

// Interrupted: after a rekey or its promotion the master key rotation
// waits for the restart.
func (p promised) Interrupted(ctx context.Context, work json.RawMessage, receipt string) error {
	r := p.m.restart()
	var op api.Op
	if jsonstrict.Decode(work, &op) == nil && (op == api.OpSystemControlRekey || op == api.OpSystemControlRekeyPromote) {
		r.Unfinished = api.NotifyBody(api.EventControlRestartFailed) + "_rekey"
	}
	return r.Interrupted(ctx, work, receipt)
}

func (m *Module) restart() module.SelfRestart {
	return module.SelfRestart{Env: m.Env, Units: m.CTL.Units, Unit: m.CTL.Unit, Restarted: api.EventControlRestarted, RestartFailed: api.EventControlRestartFailed, Retry: "airctl system control restart"}
}

// RegisterCompensators registers the host agent-reload that follows a
// restored drop-in.
func (m *Module) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoCTLReload, func(ctx context.Context, _ string) error { return m.CTL.Units.DaemonReload(ctx) })
}
