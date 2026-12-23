package account

import (
	"slices"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	acct "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

func (m *Module) userList(c module.TypedCall[api.UserListParams]) (any, error) {
	p := c.Params
	if p.Kind != "" && !validate.UserKind(p.Kind) {
		return nil, fault.User(fault.Invalid, "err.detail.identity.kind_human_bot_system", nil, "kind must be human, bot or system")
	}
	recs, err := m.records(c.Ctx)
	if err != nil {
		return nil, err
	}
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	lay, err := m.layout(c.Ctx)
	if err != nil {
		return nil, err
	}
	out := []api.UserInfo{}
	for _, u := range f.allU {
		origin := module.OriginOf(recs, u.Name)
		if !acct.ListedUser(u, origin, lay) {
			continue
		}
		ui := module.UserInfoOf(acct.ViewUser(u, origin, lay))
		if p.Kind != "" && ui.Kind != p.Kind || p.Group != "" && !slices.Contains(ui.Groups, p.Group) {
			continue
		}
		out = append(out, ui)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *Module) userShow(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	_, view, _, err := m.viewUser(c.Ctx, f, name)
	if err != nil {
		return nil, err
	}
	ui := module.UserInfoOf(view)
	if view.CanKeys && c.Grant.Field("keys") {
		if ks, err := m.Keys.Describe(c.Ctx, name); err == nil {
			ui.Keys = ks
		}
	}
	return ui, nil
}

func (m *Module) groupList(c module.TypedCall[api.Empty]) (any, error) {
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	lay, err := m.layout(c.Ctx)
	if err != nil {
		return nil, err
	}
	out := []api.GroupInfo{}
	for _, g := range f.allG {
		if !acct.ListedGroup(g, lay) {
			continue
		}
		out = append(out, module.GroupInfoOf(acct.ViewGroup(g, lay)))
	}
	return out, nil
}
