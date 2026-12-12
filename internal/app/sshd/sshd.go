// Package sshd manages allow-listed sshd settings through airctl's drop-in.
package sshd

import (
	"errors"
	"os"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	dsshd "github.com/A1rcreach/AirCLI-CTL/internal/domain/sshd"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{Module: "sshd", Emits: []string{"sshd"}}

// Module is the sshd use-case module.
type Module struct {
	Env     module.Env
	Journal journal.Scope[struct{}]
	Sshd    port.Sshd
	Files   port.Files
	Units   port.UnitControl
	// Unit is the ssh service reloaded after a change ("ssh.service").
	Unit string
}

// Ops is the module's operation table. A crashed change rolls back to
// the saved drop-in.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpSshdShow, Class: access.PublicRead, Effect: module.Read, Resource: module.SystemResource, Handler: m.show},
		{Op: api.OpSshdSet, Class: access.AdminOnly, Effect: module.Journaled, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.set},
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

func (m *Module) show(c *module.Call) (any, error) {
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

func (m *Module) set(c *module.Call) (any, error) {
	p := c.Params.(*api.SshdSetParams)
	k, v, err := dsshd.Normalize(p.Key, p.Value)
	if err != nil {
		return nil, err
	}
	settings, err := m.managed()
	if err != nil {
		return nil, err
	}
	settings[k] = v
	content := []byte(dsshd.Render(settings))
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSshdSet), dsshd.Allowed[k].Name, c.Subject.UID, p, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	restore, err := op.BackupFile(m.Sshd.DropInPath())
	if err != nil {
		return fail(err)
	}
	if err := op.Undo(c.Ctx, restore); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.Files.WriteFile(m.Sshd.DropInPath(), content, 0o644, 0, 0); err != nil {
		return fail(err)
	}
	if err := m.Sshd.Test(c.Ctx); err != nil {
		return fail(fault.New(fault.Invalid, "%v (drop-in restored)", err))
	}
	if st, err := m.Units.Status(c.Ctx, m.Unit); err == nil && st.ActiveState == "active" {
		if _, err := m.Units.ReloadOrRestart(c.Ctx, m.Unit); err != nil {
			return fail(err)
		}
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	if err := op.Commit(c.Ctx); err != nil {
		return fail(err)
	}
	if m.Env.Events != nil {
		m.Env.Events.Publish(c.Ctx, "sshd.set", dsshd.Allowed[k].Name, v)
	}
	return api.OpResult{OpID: op.ID(), Message: dsshd.Allowed[k].Name + " " + v + " (sshd -t passed)"}, nil
}
