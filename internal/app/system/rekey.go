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
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// MasterKey is the CTL service's master key on the machine: the sealed
// current and next keys and the CTL unit's drop-in that loads them.
type MasterKey struct {
	// Seal runs a cred.seal step (the plan's credential executor).
	Seal    StepRunner
	Files   port.Files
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

const undoCTLReload = "system.ctl.daemon-reload"

// ctlRekey starts a master key rotation: the daemon seals a fresh key as
// ctl-master-next, the drop-in loads both keys, and the CTL service
// restarts after the receipt. At its start the CTL service reseals every
// sealed row under the next key and asks for the promotion.
func (m *Module) ctlRekey(c *module.Call) (any, error) {
	k, unit := m.CTL.Key, m.CTL.Unit
	if unit == "" || k.DropIn == "" {
		return nil, fault.New(fault.Unsupported, "no CTL service is configured (web.ctl_unit)")
	}
	if ok, err := k.Files.Exists(k.Next); err != nil {
		return nil, err
	} else if ok {
		return nil, fault.New(fault.Conflict, "a master key rotation is in progress: the CTL service finishes it at its next start")
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSystemCTLRekey), unit, c.Subject.UID, map[string]string{"unit": unit}, nil)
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
	if err := op.Commit(c.Ctx, k.Owned.Record(wrote...)); err != nil {
		return fail(err)
	}
	return m.restartAfter(op.ID(), unit, "next master key sealed; "+unit+" restarts after this reply and reseals its records"), nil
}

// ctlRekeyPromote makes the next key the current one: its ciphertext
// replaces the current file, the next file goes and the drop-in loads one
// key again; the CTL service restarts after the receipt. With no next key
// the promotion already happened (the CTL service checked that its
// records are sealed under the key it loaded) and the reply is success.
func (m *Module) ctlRekeyPromote(c *module.Call) (any, error) {
	k, unit := m.CTL.Key, m.CTL.Unit
	if unit == "" || k.DropIn == "" {
		return nil, fault.New(fault.Unsupported, "no CTL service is configured (web.ctl_unit)")
	}
	ok, err := k.Files.Exists(k.Next)
	if err != nil {
		return nil, err
	}
	if !ok {
		return api.RestartReceipt{Unit: unit, Message: "the next master key is already current"}, nil
	}
	next, _, err := k.Files.ReadFile(k.Next, 64<<10)
	if err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSystemCTLRekeyPromote), unit, c.Subject.UID, map[string]string{"unit": unit}, nil)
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
	if err := op.Commit(c.Ctx, k.Owned.Record(machine.Wrote(machine.KindCredFile, k.Current, "", next), machine.Removed(machine.KindCredFile, k.Next))); err != nil {
		return fail(err)
	}
	return m.restartAfter(op.ID(), unit, "next master key made current; "+unit+" restarts after this reply"), nil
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

// restartAfter is the receipt of op with the CTL service's restart
// following it.
func (m *Module) restartAfter(opID, unit, msg string) module.Receipt {
	restart := module.SelfRestart{Units: m.CTL.Units, Unit: unit, Event: "ctl", Title: "CTL service restart failed"}
	return module.Receipt{Result: api.RestartReceipt{OpID: opID, Unit: unit, Message: msg}, Then: restart.After(m.Env, opID)}
}

// RegisterCompensators registers the daemon-reload that follows a
// restored drop-in.
func (m *Module) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoCTLReload, func(ctx context.Context, _ string) error { return m.CTL.Units.DaemonReload(ctx) })
}
