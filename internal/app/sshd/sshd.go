// Package sshd is the host agent's sshd machine module: the internal read
// state.sshd (what airctl's drop-in holds and what sshd runs with) and
// the intent sshd.fragment.apply, which installs a drop-in the control
// service rendered after checking it against the safety floor, runs
// sshd -t and reloads ssh; a failure or a crash restores the old drop-in.
package sshd

import (
	"context"
	"errors"
	"os"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	dsshd "github.com/A1rcreach/AirCLI-CTL/internal/sshdconf"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{Module: "sshd"}

// Module is the sshd machine module.
type Module struct {
	Sshd  spi.Sshd
	Files spi.Files
	Units spi.UnitControl
	// Unit is the ssh service reloaded after a change ("ssh.service").
	Unit string
}

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpStateSshd, Meta: access.OpMeta{Mode: access.ModeInternal}, Effect: module.Read, Resource: module.SystemResource, Handler: m.state},
	}
}

func (m *Module) managed() (map[string]string, error) {
	b, _, err := m.Files.ReadFile(m.Sshd.DropInPath(), 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	return dsshd.ParseDropIn(string(b)), nil
}

func (m *Module) state(c *module.Call) (any, error) {
	managed, err := m.managed()
	if err != nil {
		return nil, err
	}
	res := api.SshdResult{Settings: map[string]string{}, Managed: map[string]string{}}
	for k, v := range managed {
		res.Managed[dsshd.Allowed[k].Name] = v
	}
	out, err := m.Sshd.Effective(c.Ctx)
	if err == nil {
		eff := dsshd.ParseEffective(out)
		for k, a := range dsshd.Allowed {
			if v, ok := eff[k]; ok {
				res.Settings[a.Name] = v
			}
		}
	}
	return res, nil
}

// Intents names the intent the module performs.
func (m *Module) Intents() []api.Intent { return []api.Intent{api.IntentSshdFragment} }

func fragment(s api.Step) (api.SshdFragment, error) {
	var f api.SshdFragment
	if err := jsonstrict.Decode(s.Payload, &f); err != nil {
		return f, fault.User(fault.Invalid, "err.detail.plan.payload", nil, "payload: %v", err)
	}
	return f, nil
}

// Check is the safety floor: the only target is airctl's drop-in, and its
// content passes dsshd.CheckDropIn (expected digests come with owned).
func (m *Module) Check(s api.Step) error {
	if s.Target != dsshd.DropInName {
		return fault.User(fault.SafetyCheck, "err.detail.host.sshd_fragment_only", map[string]string{"name": dsshd.DropInName}, "the only sshd fragment is %s", dsshd.DropInName)
	}
	if s.Expect != "" {
		return fault.User(fault.SafetyCheck, "err.detail.host.sshd_expect_unchecked", nil, "expected digests are not checked yet")
	}
	f, err := fragment(s)
	if err != nil {
		return err
	}
	return dsshd.CheckDropIn(f.Content)
}

// Run backs the drop-in up (the undo), writes the new one, runs sshd -t
// and reloads ssh when it is running.
func (m *Module) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	f, err := fragment(s)
	if err != nil {
		return nil, err
	}
	restore, err := op.BackupFile(m.Sshd.DropInPath())
	if err != nil {
		return nil, err
	}
	// Undo replays LIFO: restore the drop-in first, then reload sshd so
	// the running daemon matches the restored configuration.
	if err := op.Undo(ctx, journal.NewStep(undoReload, reloadUndo{Unit: m.Unit}), restore); err != nil {
		return nil, err
	}
	if err := m.Files.WriteFile(m.Sshd.DropInPath(), []byte(f.Content), 0o644, 0, 0); err != nil {
		return nil, err
	}
	if err := m.Sshd.Test(ctx); err != nil {
		return nil, fault.User(fault.Invalid, "err.detail.host.drop_in_restored", nil, "%v (drop-in restored)", err)
	}
	if st, err := m.Units.Status(ctx, m.Unit); err == nil && st.ActiveState == "active" {
		if _, err := m.Units.ReloadOrRestart(ctx, m.Unit); err != nil {
			return nil, err
		}
	}
	return []machine.Owned{machine.Wrote(machine.KindSshdFragment, m.Sshd.DropInPath(), "", []byte(f.Content))}, nil
}

const undoReload = "sshd.reload"

type reloadUndo struct {
	Unit string `json:"unit"`
}

// RegisterCompensators registers the idempotent sshd reload compensator
// executed after the drop-in file is restored on rollback.
func (m *Module) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoReload, func(ctx context.Context, p reloadUndo) error {
		unit := p.Unit
		if unit == "" {
			unit = m.Unit
		}
		st, err := m.Units.Status(ctx, unit)
		if err != nil {
			return err
		}
		if st.ActiveState != "active" {
			return nil
		}
		_, err = m.Units.ReloadOrRestart(ctx, unit)
		return err
	})
}
