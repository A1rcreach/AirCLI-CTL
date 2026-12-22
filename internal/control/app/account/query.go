package account

import (
	"fmt"
	"slices"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

func (m *Module) records(c *module.Call) (map[string]port.HostAccount, error) {
	out := map[string]port.HostAccount{}
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		rs, err := tx.ListHostAccounts()
		for _, r := range rs {
			out[r.Name] = r
		}
		return err
	})
	return out, err
}

func info(f facts, u api.HostUserFact, recs map[string]port.HostAccount) api.UserInfo {
	groups := f.groupsOf(u.Name)
	r, managed := recs[u.Name]
	kind := r.Kind
	if !managed {
		kind = validate.KindHuman
		if slices.Contains(groups, validate.BotsGroup) {
			kind = validate.KindBot
		}
	}
	return api.UserInfo{Name: u.Name, UID: u.UID, Kind: kind, Managed: managed, Shell: u.Shell, Disabled: disabled(u.Shell), Groups: groups}
}

// loginUser reports whether u is an ordinary login account (uid
// 1000..59999) or the ops account.
func loginUser(u api.HostUserFact, ops string) bool {
	return (u.UID >= 1000 && u.UID < 60000) || u.Name == ops
}

func (m *Module) userList(c *module.Call) (any, error) {
	p := c.Params.(*api.UserListParams)
	if p.Kind != "" && !validate.UserKind(p.Kind) {
		return nil, fault.User(fault.Invalid, "err.detail.identity.kind_human_bot_system", nil, "kind must be human, bot or system")
	}
	recs, err := m.records(c)
	if err != nil {
		return nil, err
	}
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	h, err := m.Machine.Host(c.Ctx)
	if err != nil {
		return nil, err
	}
	out := []api.UserInfo{}
	for _, u := range f.all.Users {
		if _, ok := recs[u.Name]; !ok && !loginUser(u, h.OpsUser) {
			continue
		}
		ui := info(f, u, recs)
		if p.Kind != "" && ui.Kind != p.Kind || p.Group != "" && !slices.Contains(ui.Groups, p.Group) {
			continue
		}
		out = append(out, ui)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Module) userShow(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	if err := validate.UserName(name, "user"); err != nil {
		return nil, err
	}
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	u, ok := f.users[name]
	if !ok {
		return nil, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "user", "name": fmt.Sprint(name)}, "user %s does not exist", name)
	}
	recs, err := m.records(c)
	if err != nil {
		return nil, err
	}
	h, err := m.Machine.Host(c.Ctx)
	if err != nil {
		return nil, err
	}
	ui := info(f, u, recs)
	if loginUser(u, h.OpsUser) && c.Grant.Decision.Scope != policy.ScopePublic {
		if ks, err := m.Keys.Describe(c.Ctx, name); err == nil {
			ui.Keys = ks
		}
	}
	return ui, nil
}

func (m *Module) groupList(c *module.Call) (any, error) {
	managed := map[string]bool{}
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		gs, err := tx.ListHostGroups()
		for _, g := range gs {
			managed[g] = true
		}
		return err
	}); err != nil {
		return nil, err
	}
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	h, err := m.Machine.Host(c.Ctx)
	if err != nil {
		return nil, err
	}
	out := []api.GroupInfo{}
	for _, g := range f.all.Groups {
		if !managed[g.Name] && (g.GID < 1000 || g.GID >= 60000) && g.Name != validate.SudoGroup && g.Name != h.OpsGroup {
			continue
		}
		out = append(out, api.GroupInfo{Name: g.Name, GID: g.GID, Managed: managed[g.Name], Members: g.Members})
	}
	return out, nil
}
