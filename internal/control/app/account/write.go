package account

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	acct "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

func (m *Module) userCreate(c module.TypedCall[api.UserCreateParams]) (any, error) {
	p := c.Params
	kind := p.Kind
	if kind == "" {
		kind = validate.KindHuman
	}
	if !validate.UserKind(kind) {
		return nil, fault.User(fault.Invalid, "err.detail.identity.kind_human_bot_system", nil, "kind must be human, bot or system")
	}
	if err := validate.UserName(p.Name, "user"); err != nil {
		return nil, err
	}
	h, err := m.Machine.Host(c.Ctx)
	if err != nil {
		return nil, err
	}
	if validate.ReservedUsers[p.Name] || validate.PrivilegedGroups[p.Name] || p.Name == h.OpsUser {
		return nil, fault.User(fault.Denied, "err.detail.identity.user_name_is_reserved", map[string]string{"name": fmt.Sprint(p.Name)}, "user name %s is reserved", p.Name)
	}
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	if _, ok := f.users[p.Name]; ok {
		return nil, fault.User(fault.Conflict, "err.detail.identity.user_already_exists", map[string]string{"user": fmt.Sprint(p.Name)}, "user %s already exists", p.Name)
	}
	if _, ok := f.groups[p.Name]; ok {
		return nil, fault.User(fault.Conflict, "err.detail.node.exists", map[string]string{"kind": "group", "name": fmt.Sprint(p.Name)}, "a group named %s already exists", p.Name)
	}
	ch := change{Put: &port.HostAccount{Name: p.Name, Kind: kind, CreatedAt: m.Env.Now().Unix()}, Event: api.EventHostUserCreated, Subject: p.Name, Data: kind}
	var steps []api.Step
	if kind == validate.KindBot {
		if _, ok := f.groups[validate.BotsGroup]; !ok {
			steps = append(steps, step(api.IntentHostGroupEnsure, validate.BotsGroup, nil))
			ch.AddGroup = validate.BotsGroup
		}
	}
	steps = append(steps, step(api.IntentHostUserEnsure, p.Name, api.HostUser{Kind: kind}))
	if kind == validate.KindBot {
		steps = append(steps, step(api.IntentHostGroupMember, validate.BotsGroup, api.HostMember{User: p.Name, Present: true}))
	}
	st, err := m.commit(c.Call, ch, p.Name, steps...)
	if err != nil {
		return nil, err
	}
	uid := "?"
	if after, err := m.facts(c.Ctx); err == nil {
		if u, ok := after.users[p.Name]; ok {
			uid = fmt.Sprint(u.UID)
		}
	}
	if kind == validate.KindSystem {
		return result(st, api.Result("result.account.service_created", "name", p.Name, "uid", uid, "group", p.Name)), nil
	}
	return result(st, api.Result("result.account.user_created", "kind", kind, "name", p.Name, "uid", uid)), nil
}

func (m *Module) userDelete(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	_, view, rec, err := m.viewUser(c.Ctx, f, name)
	if err != nil {
		return nil, err
	}
	if err := refuseView(view); err != nil {
		return nil, err
	}
	if f.isMember(validate.SudoGroup, name) {
		return nil, fault.User(fault.Conflict, "err.detail.identity.user_has_sudo_revoke_it_first", map[string]string{"user": fmt.Sprint(name)}, "user %s has sudo; revoke it first", name)
	}
	ch := change{Event: api.EventHostUserDeleted, Subject: name}
	if rec.Name != "" {
		ch.Delete = name
	}
	st, err := m.commit(c.Call, ch, name, step(api.IntentHostUserRemove, name, nil))
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.account.user_deleted", "name", name)), nil
}

func (m *Module) userShell(which api.Op) func(module.TypedCall[api.NameParams]) (any, error) {
	return func(c module.TypedCall[api.NameParams]) (any, error) {
		name := c.Params.Name
		f, err := m.facts(c.Ctx)
		if err != nil {
			return nil, err
		}
		u, view, rec, err := m.viewUser(c.Ctx, f, name)
		if err != nil {
			return nil, err
		}
		if err := refuseView(view); err != nil {
			return nil, err
		}
		if !view.CanShell {
			return nil, fault.User(fault.Invalid, "err.detail.identity.user_service_account_never_logs_gets", map[string]string{"user": fmt.Sprint(name)}, "user %s is a service account; it never logs in or gets sudo", name)
		}
		want, ev, word := validate.LoginShell, api.EventHostUserEnabled, "enabled"
		if which == api.OpHostUserDisable {
			want, ev, word = validate.NoLoginShell, api.EventHostUserDisabled, "disabled"
		}
		if u.Shell == want {
			return api.OpResult{Text: api.Result("result.account.already", "name", name, "state", word)}, nil
		}
		kind := rec.Kind
		if kind == "" {
			kind = view.Kind
		}
		st, err := m.commit(c.Call, change{Event: ev, Subject: name, Data: want}, name, step(api.IntentHostUserEnsure, name, api.HostUser{Kind: kind, Shell: want}))
		if err != nil {
			return nil, err
		}
		return result(st, api.Result("result.account.shell", "name", name, "shell", want)), nil
	}
}

func (m *Module) grantSudo(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	_, view, _, err := m.viewUser(c.Ctx, f, name)
	if err != nil {
		return nil, err
	}
	if err := refuseView(view); err != nil {
		return nil, err
	}
	if err := refuseSudo(name, view); err != nil {
		return nil, err
	}
	steps := []api.Step{step(api.IntentHostSudoersPut, name, api.HostSudoers{Present: true})}
	if !f.isMember(validate.SudoGroup, name) {
		steps = append(steps, step(api.IntentHostGroupMember, validate.SudoGroup, api.HostMember{User: name, Present: true}))
	}
	st, err := m.commit(c.Call, change{Event: api.EventHostUserSudoGranted, Subject: name}, name, steps...)
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.account.sudo_granted", "name", name)), nil
}

func (m *Module) revokeSudo(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	_, view, _, err := m.viewUser(c.Ctx, f, name)
	if err != nil {
		return nil, err
	}
	if err := refuseView(view); err != nil {
		return nil, err
	}
	var steps []api.Step
	if f.isMember(validate.SudoGroup, name) {
		steps = append(steps, step(api.IntentHostGroupMember, validate.SudoGroup, api.HostMember{User: name, Present: false}))
	}
	steps = append(steps, step(api.IntentHostSudoersPut, name, api.HostSudoers{Present: false}))
	st, err := m.commit(c.Call, change{Event: api.EventHostUserSudoRevoked, Subject: name}, name, steps...)
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.account.sudo_revoked", "name", name)), nil
}

func (m *Module) groupCreate(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	if err := validate.UserName(name, "group"); err != nil {
		return nil, err
	}
	h, err := m.Machine.Host(c.Ctx)
	if err != nil {
		return nil, err
	}
	if validate.PrivilegedGroups[name] || validate.ReservedUsers[name] || name == h.OpsGroup {
		return nil, fault.User(fault.Denied, "err.detail.identity.group_name_is_reserved", map[string]string{"name": fmt.Sprint(name)}, "group name %s is reserved", name)
	}
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	if _, ok := f.groups[name]; ok {
		return nil, fault.User(fault.Conflict, "err.detail.identity.group_already_exists", map[string]string{"group": fmt.Sprint(name)}, "group %s already exists", name)
	}
	st, err := m.commit(c.Call, change{AddGroup: name, Event: api.EventGroupCreated, Subject: name}, name, step(api.IntentHostGroupEnsure, name, nil))
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.account.group_created", "name", name)), nil
}

func (m *Module) viewGroup(ctx context.Context, f facts, name string) (acct.GroupFact, acct.GroupView, error) {
	if err := validate.UserName(name, "group"); err != nil {
		return acct.GroupFact{}, acct.GroupView{}, err
	}
	g, ok := f.groups[name]
	if !ok {
		return g, acct.GroupView{}, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "group", "name": fmt.Sprint(name)}, "group %s does not exist", name)
	}
	lay, err := m.layout(ctx)
	if err != nil {
		return g, acct.GroupView{}, err
	}
	return g, acct.ViewGroup(g, lay), nil
}

func (m *Module) groupDelete(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	g, view, err := m.viewGroup(c.Ctx, f, name)
	if err != nil {
		return nil, err
	}
	if !view.Manageable {
		return nil, fault.User(fault.Denied, "err.detail.identity.group_privileged_never_managed_through_aircreach", map[string]string{"group": fmt.Sprint(name)}, "group %s is privileged and never managed through AirCreach", name)
	}
	for _, u := range f.allU {
		if u.GID == g.GID {
			return nil, fault.User(fault.Conflict, "err.detail.identity.group_is_the_primary_group_of", map[string]string{"group": fmt.Sprint(name), "value": fmt.Sprint(u.Name)}, "group %s is the primary group of %s", name, u.Name)
		}
	}
	st, err := m.commit(c.Call, change{RemoveGroup: name, Event: api.EventGroupDeleted, Subject: name}, name, step(api.IntentHostGroupRemove, name, nil))
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.account.group_deleted", "name", name)), nil
}

func (m *Module) member(which api.Op) func(module.TypedCall[api.GroupMemberParams]) (any, error) {
	return func(c module.TypedCall[api.GroupMemberParams]) (any, error) {
		p := c.Params
		if err := validate.UserName(p.User, "user"); err != nil {
			return nil, err
		}
		f, err := m.facts(c.Ctx)
		if err != nil {
			return nil, err
		}
		_, gview, err := m.viewGroup(c.Ctx, f, p.Group)
		if err != nil {
			return nil, err
		}
		if !gview.Manageable {
			return nil, fault.User(fault.Denied, "err.detail.identity.group_privileged_never_managed_through_aircreach", map[string]string{"group": fmt.Sprint(p.Group)}, "group %s is privileged and never managed through AirCreach", p.Group)
		}
		_, uview, _, err := m.viewUser(c.Ctx, f, p.User)
		if err != nil {
			return nil, err
		}
		if !uview.CanJoinGroup {
			return nil, fault.User(fault.Denied, "err.detail.identity.user_is_a_system_account", map[string]string{"user": fmt.Sprint(p.User)}, "user %s is a system account", p.User)
		}
		add := which == api.OpGroupMemberAdd
		if f.isMember(p.Group, p.User) == add {
			return api.OpResult{Text: api.Result("result.common.no_change")}, nil
		}
		ev := api.EventGroupMemberAdded
		if !add {
			ev = api.EventGroupMemberRemoved
		}
		st, err := m.commit(c.Call, change{Event: ev, Subject: p.Group, Data: p.User}, p.Group,
			step(api.IntentHostGroupMember, p.Group, api.HostMember{User: p.User, Present: add}))
		if err != nil {
			return nil, err
		}
		return result(st, api.Result("result.account.group_member", "op", string(which), "group", p.Group, "user", p.User)), nil
	}
}
