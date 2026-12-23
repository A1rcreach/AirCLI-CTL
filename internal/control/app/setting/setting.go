// Package setting is the configuration module: it joins the items every
// module declares (module.Configurer) into the registry, serves the
// catalog with its texts, keeps each account's user values, the system
// values and the administrators' policies on user items, and shows the
// System section's configured part (system.config.show). Consumers read a
// system value through Int each time they need it, so a change is in force
// at once.
package setting

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/i18n"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

// Repo is the module's view of a transaction.
type Repo interface {
	port.SettingRepo
}

// Daemon is the host agent's part of the System section (its own settings and
// link generations), read over the link.
type Daemon interface {
	Settings(ctx context.Context) (api.AgentSettingsResult, error)
}

// Module is the configuration use-case module.
type Module struct {
	Env   module.Env
	Store port.UnitOfWork[Repo]
	// CTL is the control service's configured settings (read from its
	// configuration file at start).
	CTL    api.ControlSettings
	Daemon Daemon

	reg     *ds.Registry
	catalog api.SettingCatalogResult
}

// Name is the module name.
func (m *Module) Name() string { return "setting" }

// Load joins the modules' declarations into the registry and renders the
// catalog; a declaration that fails the registry's checks stops the start.
func (m *Module) Load(sets []ds.Set) error {
	locales := i18n.Locales()
	has := func(key string) bool {
		for _, l := range locales {
			if !i18n.For(l).Has(key) {
				return false
			}
		}
		return true
	}
	reg, err := ds.NewRegistry(has, sets...)
	if err != nil {
		return err
	}
	text := func(l, key string) string { s, _ := i18n.For(l).Lookup(key); return s }
	cat := api.SettingCatalogResult{Items: []api.SettingItem{}, Categories: map[string]api.LocalizedNames{}}
	for _, d := range reg.All() {
		it := api.SettingItem{Key: string(d.Key), Scope: string(d.Scope), Kind: string(d.Kind), Default: json.RawMessage(d.Default),
			Values: d.Values, Pattern: d.Pattern, MaxItems: d.MaxItems, Category: string(d.Category), Order: d.Order,
			Security: d.Security, Lockable: d.Lockable, Floor: d.Floor, Public: d.Public, Text: map[string]api.SettingText{}}
		if d.Kind == ds.Int {
			it.Min, it.Max, it.Step = &d.Min, &d.Max, &d.Step
		}
		base := "setting." + string(d.Key)
		for _, l := range locales {
			t := api.SettingText{Title: text(l, base+".title"), Help: text(l, base+".help")}
			if len(d.Values) > 0 {
				t.Values = map[string]string{}
				for _, v := range d.Values {
					t.Values[v] = text(l, base+".v."+v)
				}
			}
			it.Text[l] = t
		}
		cat.Items = append(cat.Items, it)
		if _, ok := cat.Categories[string(d.Category)]; !ok {
			names := api.LocalizedNames{}
			for _, l := range locales {
				names[l] = text(l, ds.CategoryText(d.Category))
			}
			cat.Categories[string(d.Category)] = names
		}
	}
	cat.Digest = ds.Digest(struct {
		Items      []api.SettingItem
		Categories map[string]api.LocalizedNames
	}{cat.Items, cat.Categories})
	m.reg, m.catalog = reg, cat
	return nil
}

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	own := func(_ context.Context, s module.Caller, p any) (module.Resource, error) {
		return module.OwnedResource(module.Setting, paramKey(p), s.User), nil
	}
	sys := func(_ context.Context, _ module.Caller, p any) (module.Resource, error) {
		return module.NamedResource(module.Setting, paramKey(p)), nil
	}
	self := api.OpMeta{Mode: api.ModeSelf}
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpSettingCatalog, Meta: self, Effect: module.Read, Resource: own}, m.catalogOp),
		module.Typed(module.OpDef{Op: api.OpSettingShow, Meta: self, Effect: module.Read, Resource: own}, m.show),
		module.Typed(module.OpDef{Op: api.OpSettingSet, Meta: self, Effect: module.SelfService, Resource: own}, m.set),
		module.Typed(module.OpDef{Op: api.OpSettingReset, Meta: self, Effect: module.SelfService, Resource: own}, m.reset),
		module.Typed(module.OpDef{Op: api.OpSettingSystemShow, Meta: auth, Effect: module.Read, Resource: sys}, m.systemShow),
		// loosening a system value or a policy weakens a defence (a lockout,
		// a confirmation hold): critical-confirmed
		module.Typed(module.OpDef{Op: api.OpSettingSystemSet, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: sys}, m.systemSet),
		module.Typed(module.OpDef{Op: api.OpSettingLockSet, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: sys}, m.policySet),
		module.Typed(module.OpDef{Op: api.OpSettingLockClear, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: sys}, m.policyClear),
		module.Typed(module.OpDef{Op: api.OpSystemConfigShow, Meta: auth, Effect: module.Read, Resource: module.SystemResource}, m.configShow),
	}
}

// paramKey is the item an operation names ("" for none, "*" for a reset
// of every value).
func paramKey(p any) string {
	switch p := p.(type) {
	case *api.SettingSetParams:
		return p.Key
	case *api.SettingLockSetParams:
		return p.Key
	case *api.SettingKeyParams:
		return p.Key
	case *api.SettingResetParams:
		if len(p.Keys) == 1 {
			return p.Keys[0]
		}
		return "*"
	}
	return ""
}

// Int returns the current value of a system int item: the stored one, or
// the default while nobody changed it. It reads the database every time.
func (m *Module) Int(ctx context.Context, key ds.Key) (int64, error) {
	v, err := m.system(ctx, key, ds.Int)
	if err != nil {
		return 0, err
	}
	return ds.IntValue(v)
}

// Bool returns the current value of a system bool item: the stored one, or
// the default while nobody changed it.
func (m *Module) Bool(ctx context.Context, key ds.Key) (bool, error) {
	v, err := m.system(ctx, key, ds.Bool)
	if err != nil {
		return false, err
	}
	var b bool
	if err := jsonstrict.Decode([]byte(v), &b); err != nil {
		return false, err
	}
	return b, nil
}

// Enum returns the current value of a system enum item.
func (m *Module) Enum(ctx context.Context, key ds.Key) (string, error) {
	v, err := m.system(ctx, key, ds.Enum)
	if err != nil {
		return "", err
	}
	var s string
	if err := jsonstrict.Decode([]byte(v), &s); err != nil {
		return "", err
	}
	return s, nil
}

// List returns the current value of a system list item.
func (m *Module) List(ctx context.Context, key ds.Key) ([]string, error) {
	v, err := m.system(ctx, key, ds.List)
	if err != nil {
		return nil, err
	}
	out := []string{}
	if err := jsonstrict.Decode([]byte(v), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// system reads the canonical value of a system item of kind: the stored
// one, or the default while nobody changed it (the database every time).
func (m *Module) system(ctx context.Context, key ds.Key, kind ds.Kind) (string, error) {
	d := m.reg.Of(key)
	if d.Scope != ds.System || d.Kind != kind {
		panic("setting: " + string(key) + " is not a system " + string(kind))
	}
	v := d.Default
	err := m.Store.Read(ctx, func(r Repo) error {
		rows, err := r.ListSystemSettings()
		for _, s := range rows {
			if s.Key == string(key) {
				checked, cerr := d.Check(s.Value)
				if cerr != nil {
					return cerr
				}
				v = checked
			}
		}
		return err
	})
	return v, err
}

func (m *Module) catalogOp(c module.TypedCall[api.SettingCatalogParams]) (any, error) {
	p := c.Params
	if p.Digest == m.catalog.Digest {
		return api.SettingCatalogResult{Digest: m.catalog.Digest, Unchanged: true}, nil
	}
	return m.catalog, nil
}

// lookup finds an item of a scope.
func (m *Module) lookup(key string, scope ds.Scope) (ds.Desc, error) {
	d, ok := m.reg.Lookup(key)
	if !ok {
		return d, fault.User(fault.Invalid, "err.detail.setting.unknown_setting_setting_catalog_lists_them", map[string]string{"setting": fmt.Sprint(key)}, "unknown setting %q (setting.catalog lists them)", key)
	}
	if d.Scope != scope {
		return d, fault.User(fault.Invalid, "err.detail.setting.is_a_item_not_a_one", map[string]string{"name": fmt.Sprint(key), "scope": fmt.Sprint(d.Scope), "want": fmt.Sprint(scope)}, "%s is a %s item, not a %s one", key, d.Scope, scope)
	}
	return d, nil
}

// state is what the reads of one caller see.
type state struct {
	values   map[string]string
	revision int64
	policies map[string]port.SettingLock
	system   map[string]port.SystemSetting
}

func (m *Module) read(r Repo, account string) (state, error) {
	st := state{values: map[string]string{}, policies: map[string]port.SettingLock{}, system: map[string]port.SystemSetting{}}
	vs, rev, err := r.UserSettings(account)
	if err != nil {
		return st, err
	}
	st.revision = rev
	for _, v := range vs {
		st.values[v.Key] = v.Value
	}
	ps, err := r.ListSettingPolicies()
	if err != nil {
		return st, err
	}
	for _, p := range ps {
		st.policies[p.Key] = p
	}
	ss, err := r.ListSystemSettings()
	for _, s := range ss {
		st.system[s.Key] = s
	}
	return st, err
}

func policyOf(p port.SettingLock, ok bool) *ds.Policy {
	if !ok {
		return nil
	}
	return &ds.Policy{Lock: p.Lock, Floor: p.Floor, UpdatedBy: p.UpdatedBy, UpdatedAt: p.UpdatedAt}
}

// effective is every user item's value in force for the state's account.
func (m *Module) effective(st state) (map[string]json.RawMessage, error) {
	out := map[string]json.RawMessage{}
	for _, d := range m.reg.All() {
		if d.Scope != ds.Account {
			continue
		}
		var v *string
		if s, ok := st.values[string(d.Key)]; ok {
			checked, err := d.Check(s)
			if err != nil {
				return nil, err
			}
			v = &checked
		}
		p, ok := st.policies[string(d.Key)]
		got, err := ds.Effective(d, v, policyOf(p, ok))
		if err != nil {
			return nil, err
		}
		out[string(d.Key)] = json.RawMessage(got)
	}
	return out, nil
}

func apiPolicy(p port.SettingLock) api.SettingLock {
	out := api.SettingLock{Floor: p.Floor, UpdatedBy: p.UpdatedBy, UpdatedAt: p.UpdatedAt}
	if p.Lock != nil {
		out.Lock = json.RawMessage(*p.Lock)
	}
	return out
}

func (m *Module) show(c module.TypedCall[api.Empty]) (any, error) {
	var st state
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		st, err = m.read(r, c.Caller.User)
		return err
	}); err != nil {
		return nil, err
	}
	eff, err := m.effective(st)
	if err != nil {
		return nil, err
	}
	res := api.SettingShowResult{Account: c.Caller.User, CatalogDigest: m.catalog.Digest, Revision: st.revision,
		Values: map[string]json.RawMessage{}, Locks: map[string]api.SettingLock{}, Effective: eff, SystemEffective: map[string]json.RawMessage{}}
	for _, d := range m.reg.All() {
		k := string(d.Key)
		switch {
		case d.Scope == ds.Account:
			if v, ok := st.values[k]; ok {
				checked, err := d.Check(v)
				if err != nil {
					return nil, err
				}
				res.Values[k] = json.RawMessage(checked)
			}
			if p, ok := st.policies[k]; ok {
				res.Locks[k] = apiPolicy(p)
			}
		case d.Public:
			v := d.Default
			if s, ok := st.system[k]; ok {
				checked, err := d.Check(s.Value)
				if err != nil {
					return nil, err
				}
				v = checked
			}
			res.SystemEffective[k] = json.RawMessage(v)
		}
	}
	return res, nil
}

// own runs a change of the caller's own values and answers with the
// new revision and the effective values.
func (m *Module) own(c *module.Call, change func(r Repo) error) (any, error) {
	var res api.SettingWriteResult
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		// first: a caller with no account (root on this host) is told so
		if _, err := r.BumpSettingsRevision(c.Caller.User); err != nil {
			if fault.KindOf(err) == fault.NotFound {
				return fault.User(fault.Invalid, "err.detail.setting.account_so_personal_settings", map[string]string{"name": fmt.Sprint(c.Caller.User)}, "%s has no account, so no personal settings", c.Caller.User)
			}
			return err
		}
		if err := change(r); err != nil {
			return err
		}
		st, err := m.read(r, c.Caller.User)
		if err != nil {
			return err
		}
		eff, err := m.effective(st)
		if err != nil {
			return err
		}
		res = api.SettingWriteResult{Revision: st.revision, Effective: eff}
		return nil
	})
	return res, err
}

func (m *Module) set(c module.TypedCall[api.SettingSetParams]) (any, error) {
	p := c.Params
	d, err := m.lookup(p.Key, ds.Account)
	if err != nil {
		return nil, err
	}
	v, err := d.Check(string(p.Value))
	if err != nil {
		return nil, err
	}
	return m.own(c.Call, func(r Repo) error {
		ps, err := r.ListSettingPolicies()
		if err != nil {
			return err
		}
		for _, pol := range ps {
			if pol.Key == p.Key {
				if err := ds.Allowed(d, v, policyOf(pol, true)); err != nil {
					return err
				}
			}
		}
		return r.PutUserSetting(c.Caller.User, port.UserSetting{Key: p.Key, Value: v, UpdatedAt: m.Env.Now().Unix()})
	})
}

func (m *Module) reset(c module.TypedCall[api.SettingResetParams]) (any, error) {
	p := c.Params
	for _, k := range p.Keys {
		if _, err := m.lookup(k, ds.Account); err != nil {
			return nil, err
		}
	}
	return m.own(c.Call, func(r Repo) error { return r.DeleteUserSettings(c.Caller.User, p.Keys) })
}

func (m *Module) systemValue(d ds.Desc, s port.SystemSetting, ok bool) (api.SystemSettingValue, error) {
	v := api.SystemSettingValue{Key: string(d.Key), Current: json.RawMessage(d.Default), Default: json.RawMessage(d.Default)}
	if ok {
		checked, err := d.Check(s.Value)
		if err != nil {
			return v, err
		}
		v.Current, v.UpdatedBy, v.UpdatedAt = json.RawMessage(checked), s.UpdatedBy, s.UpdatedAt
	}
	return v, nil
}

func (m *Module) systemShow(c module.TypedCall[api.Empty]) (any, error) {
	rows := map[string]port.SystemSetting{}
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		ss, err := r.ListSystemSettings()
		for _, s := range ss {
			rows[s.Key] = s
		}
		return err
	}); err != nil {
		return nil, err
	}
	res := api.SettingSystemShowResult{Items: []api.SystemSettingValue{}}
	for _, d := range m.reg.All() {
		if d.Scope == ds.System {
			s, ok := rows[string(d.Key)]
			item, err := m.systemValue(d, s, ok)
			if err != nil {
				return nil, err
			}
			res.Items = append(res.Items, item)
		}
	}
	return res, nil
}

func (m *Module) systemSet(c module.TypedCall[api.SettingSetParams]) (any, error) {
	p := c.Params
	d, err := m.lookup(p.Key, ds.System)
	if err != nil {
		return nil, err
	}
	v, err := d.Check(string(p.Value))
	if err != nil {
		return nil, err
	}
	row := port.SystemSetting{Key: p.Key, Value: v, UpdatedBy: c.Caller.User, UpdatedAt: m.Env.Now().Unix()}
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.PutSystemSetting(row) }); err != nil {
		return nil, err
	}
	return m.systemValue(d, row, true)
}

func (m *Module) policySet(c module.TypedCall[api.SettingLockSetParams]) (any, error) {
	p := c.Params
	d, err := m.lookup(p.Key, ds.Account)
	if err != nil {
		return nil, err
	}
	if len(p.Lock) == 0 && p.Floor == nil {
		return nil, fault.User(fault.Invalid, "err.detail.setting.give_lock_floor_both", map[string]string{"name": fmt.Sprint(p.Key)}, "%s: give a lock, a floor or both", p.Key)
	}
	row := port.SettingLock{Key: p.Key, UpdatedBy: c.Caller.User, UpdatedAt: m.Env.Now().Unix()}
	if len(p.Lock) > 0 {
		if !d.Lockable {
			return nil, fault.User(fault.Invalid, "err.detail.setting.cannot_be_locked", map[string]string{"name": fmt.Sprint(p.Key)}, "%s cannot be locked", p.Key)
		}
		v, err := d.Check(string(p.Lock))
		if err != nil {
			return nil, err
		}
		row.Lock = &v
	}
	if p.Floor != nil {
		if !d.Floor {
			return nil, fault.User(fault.Invalid, "err.detail.setting.cannot_have_a_floor", map[string]string{"name": fmt.Sprint(p.Key)}, "%s cannot have a floor", p.Key)
		}
		if _, err := d.Check(strconv.FormatInt(*p.Floor, 10)); err != nil {
			return nil, err
		}
		row.Floor = p.Floor
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.PutSettingPolicy(row) }); err != nil {
		return nil, err
	}
	return api.SettingLockResult{Key: p.Key, SettingLock: apiPolicy(row)}, nil
}

func (m *Module) policyClear(c module.TypedCall[api.SettingKeyParams]) (any, error) {
	p := c.Params
	if _, err := m.lookup(p.Key, ds.Account); err != nil {
		return nil, err
	}
	var found bool
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		var err error
		found, err = r.DeleteSettingPolicy(p.Key)
		return err
	}); err != nil {
		return nil, err
	}
	if !found {
		return nil, fault.User(fault.NotFound, "err.detail.setting.has_no_policy", map[string]string{"name": fmt.Sprint(p.Key)}, "%s has no policy", p.Key)
	}
	return api.OpResult{Text: api.Result("result.setting.policy_cleared", "key", p.Key)}, nil
}

func (m *Module) configShow(c module.TypedCall[api.Empty]) (any, error) {
	d, err := m.Daemon.Settings(c.Ctx)
	if err != nil {
		return nil, err
	}
	return api.SystemConfigResult{Agent: d.Agent, Control: m.CTL, Channels: d.Channels}, nil
}

// Settings declares the interface items no other module owns (owner ui).
func (m *Module) Settings() ds.Set {
	return ds.Set{Owner: "ui", Items: uiItems}
}
