// Package settings is the System section: it shows the daemon's and the
// CTL service's configured settings with the link key versions, and owns
// the settings an administrator can change at run time (domain/setting).
// Reading, changing, range checking and the audit record all happen
// here and in the dispatcher; consumers read a value through Int each
// time they need it, so a change is in force at once.
package settings

import (
	"context"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Repo is the module's view of a transaction.
type Repo interface {
	port.SettingRepo
}

// Module is the settings use-case module.
type Module struct {
	Env   module.Env
	Store port.UnitOfWork[Repo]
	// Configured is the System section's configured part (read from the
	// configuration file at start).
	Configured api.SystemSettingsResult
	// Daemon reads the daemon's part of the section over the link.
	Daemon Daemon
}

// Daemon is the daemon's part of the System section (its own settings and
// link keys), read over the link.
type Daemon interface {
	Settings(ctx context.Context) (api.DaemonSettingsResult, error)
}

// Ops is the module's operation table.
// Name is the module name.
func (m *Module) Name() string { return "settings" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpSystemSettingsShow, Class: policy.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.show},
		// lowering a lockout or a key grace weakens a defence: hold-confirmed
		{Op: api.OpSystemSettingsSet, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.set},
	}
}

// stored returns the rows by key.
func (m *Module) stored(ctx context.Context) (map[string]port.Setting, error) {
	out := map[string]port.Setting{}
	err := m.Store.Read(ctx, func(r Repo) error {
		rows, err := r.ListSettings()
		for _, s := range rows {
			out[s.Key] = s
		}
		return err
	})
	return out, err
}

// Int returns the current value of a setting: the stored one, or the
// default while nobody changed it. It reads the database every time.
func (m *Module) Int(ctx context.Context, key setting.Key) (int64, error) {
	rows, err := m.stored(ctx)
	if err != nil {
		return 0, err
	}
	if s, ok := rows[string(key)]; ok {
		return s.Value, nil
	}
	return setting.Of(key).Default, nil
}

func (m *Module) show(c *module.Call) (any, error) {
	res := m.Configured
	d, err := m.Daemon.Settings(c.Ctx)
	if err != nil {
		return nil, err
	}
	res.Daemon, res.Links = d.Daemon, d.Links
	rows, err := m.stored(c.Ctx)
	if err != nil {
		return nil, err
	}
	res.Editable = []api.SettingInfo{}
	for _, d := range setting.All() {
		info := api.SettingInfo{Key: string(d.Key), Current: d.Default, Default: d.Default, Min: d.Min, Max: d.Max, Note: d.Note}
		if s, ok := rows[string(d.Key)]; ok {
			info.Current, info.UpdatedBy, info.UpdatedAt = s.Value, s.UpdatedBy, s.UpdatedAt
		}
		res.Editable = append(res.Editable, info)
	}
	return res, nil
}

func (m *Module) set(c *module.Call) (any, error) {
	p := c.Params.(*api.SettingSetParams)
	d, ok := setting.Lookup(p.Key)
	if !ok {
		return nil, fault.New(fault.Invalid, "unknown setting %q (airctl system settings show lists them)", p.Key)
	}
	if err := d.Check(p.Value); err != nil {
		return nil, err
	}
	row := port.Setting{Key: p.Key, Value: p.Value, UpdatedBy: c.Caller.User, UpdatedAt: m.Env.Now().Unix()}
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.PutSetting(row) }); err != nil {
		return nil, err
	}
	return api.OpResult{Message: p.Key + " is now " + strconv.FormatInt(p.Value, 10) + " (in force at once)"}, nil
}
