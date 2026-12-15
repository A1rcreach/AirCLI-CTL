package account

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

func (m *Module) userCreate(c *module.Call) (any, error) {
	p := c.Params.(*api.UserCreateParams)
	kind := p.Kind
	if kind == "" {
		kind = validate.KindHuman
	}
	if !validate.UserKind(kind) {
		return nil, fault.New(fault.Invalid, "kind must be human, bot or system")
	}
	if err := validate.UserName(p.Name, "user"); err != nil {
		return nil, err
	}
	h, err := m.Machine.Host(c.Ctx)
	if err != nil {
		return nil, err
	}
	if validate.ReservedUsers[p.Name] || validate.PrivilegedGroups[p.Name] || p.Name == h.OpsUser {
		return nil, fault.New(fault.Denied, "user name %s is reserved", p.Name)
	}
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	if _, ok := f.users[p.Name]; ok {
		return nil, fault.New(fault.Conflict, "user %s already exists", p.Name)
	}
	if _, ok := f.groups[p.Name]; ok {
		return nil, fault.New(fault.Conflict, "a group named %s already exists", p.Name)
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
	st, err := m.commit(c, ch, p.Name, steps...)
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
		return result(st, fmt.Sprintf("service account %s created (uid %s, group %s, no login)", p.Name, uid, p.Name)), nil
	}
	return result(st, fmt.Sprintf("%s user %s created (uid %s, password locked; add a key with sshkey add)", kind, p.Name, uid)), nil
}

func (m *Module) userDelete(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	if _, _, err := m.managedUser(c, f, name); err != nil {
		return nil, err
	}
	if f.isMember(validate.SudoGroup, name) {
		return nil, fault.New(fault.Conflict, "user %s has sudo; revoke it first", name)
	}
	st, err := m.commit(c, change{Delete: name, Event: api.EventHostUserDeleted, Subject: name}, name, step(api.IntentHostUserRemove, name, nil))
	if err != nil {
		return nil, err
	}
	return result(st, "user "+name+" and home deleted"), nil
}

func (m *Module) userShell(which api.Op) module.Handler {
	return func(c *module.Call) (any, error) {
		name := c.Params.(*api.NameParams).Name
		f, err := m.facts(c.Ctx)
		if err != nil {
			return nil, err
		}
		u, rec, err := m.loginManaged(c, f, name)
		if err != nil {
			return nil, err
		}
		want, ev, word := validate.LoginShell, api.EventHostUserEnabled, "enabled"
		if which == api.OpHostUserDisable {
			want, ev, word = validate.NoLoginShell, api.EventHostUserDisabled, "disabled"
		}
		if u.Shell == want {
			return api.OpResult{Message: "user " + name + " already " + word}, nil
		}
		st, err := m.commit(c, change{Event: ev, Subject: name, Data: want}, name, step(api.IntentHostUserEnsure, name, api.HostUser{Kind: rec.Kind, Shell: want}))
		if err != nil {
			return nil, err
		}
		return result(st, "user "+name+" shell set to "+want), nil
	}
}

func (m *Module) grantSudo(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	if _, _, err := m.loginManaged(c, f, name); err != nil {
		return nil, err
	}
	steps := []api.Step{step(api.IntentHostSudoersPut, name, api.HostSudoers{Present: true})}
	if !f.isMember(validate.SudoGroup, name) {
		steps = append(steps, step(api.IntentHostGroupMember, validate.SudoGroup, api.HostMember{User: name, Present: true}))
	}
	st, err := m.commit(c, change{Event: api.EventHostUserSudoGranted, Subject: name}, name, steps...)
	if err != nil {
		return nil, err
	}
	return result(st, "sudo granted to "+name+" (sudo group + sudoers drop-in)"), nil
}

func (m *Module) revokeSudo(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	if _, _, err := m.managedUser(c, f, name); err != nil {
		return nil, err
	}
	var steps []api.Step
	if f.isMember(validate.SudoGroup, name) {
		steps = append(steps, step(api.IntentHostGroupMember, validate.SudoGroup, api.HostMember{User: name, Present: false}))
	}
	steps = append(steps, step(api.IntentHostSudoersPut, name, api.HostSudoers{Present: false}))
	st, err := m.commit(c, change{Event: api.EventHostUserSudoRevoked, Subject: name}, name, steps...)
	if err != nil {
		return nil, err
	}
	return result(st, "sudo revoked from "+name), nil
}

func (m *Module) groupCreate(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	if err := validate.UserName(name, "group"); err != nil {
		return nil, err
	}
	h, err := m.Machine.Host(c.Ctx)
	if err != nil {
		return nil, err
	}
	if validate.PrivilegedGroups[name] || validate.ReservedUsers[name] || name == h.OpsGroup {
		return nil, fault.New(fault.Denied, "group name %s is reserved", name)
	}
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	if _, ok := f.groups[name]; ok {
		return nil, fault.New(fault.Conflict, "group %s already exists", name)
	}
	st, err := m.commit(c, change{AddGroup: name, Event: api.EventGroupCreated, Subject: name}, name, step(api.IntentHostGroupEnsure, name, nil))
	if err != nil {
		return nil, err
	}
	return result(st, "group "+name+" created"), nil
}

func (m *Module) groupDelete(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	if err := m.managedGroup(c.Ctx, name); err != nil {
		return nil, err
	}
	f, err := m.facts(c.Ctx)
	if err != nil {
		return nil, err
	}
	g, ok := f.groups[name]
	if !ok {
		return nil, fault.New(fault.NotFound, "group %s does not exist", name)
	}
	for _, u := range f.all.Users {
		if u.GID == g.GID {
			return nil, fault.New(fault.Conflict, "group %s is the primary group of %s", name, u.Name)
		}
	}
	st, err := m.commit(c, change{RemoveGroup: name, Event: api.EventGroupDeleted, Subject: name}, name, step(api.IntentHostGroupRemove, name, nil))
	if err != nil {
		return nil, err
	}
	return result(st, "group "+name+" deleted"), nil
}

func (m *Module) member(which api.Op) module.Handler {
	return func(c *module.Call) (any, error) {
		p := c.Params.(*api.GroupMemberParams)
		if err := validate.UserName(p.User, "user"); err != nil {
			return nil, err
		}
		if err := m.managedGroup(c.Ctx, p.Group); err != nil {
			return nil, err
		}
		f, err := m.facts(c.Ctx)
		if err != nil {
			return nil, err
		}
		u, ok := f.users[p.User]
		if !ok {
			return nil, fault.New(fault.NotFound, "user %s does not exist", p.User)
		}
		h, err := m.Machine.Host(c.Ctx)
		if err != nil {
			return nil, err
		}
		if u.UID < 1000 && p.User != h.OpsUser {
			return nil, fault.New(fault.Denied, "user %s is a system account", p.User)
		}
		add := which == api.OpGroupMemberAdd
		if f.isMember(p.Group, p.User) == add {
			return api.OpResult{Message: "no change"}, nil
		}
		ev := api.EventGroupMemberAdded
		if !add {
			ev = api.EventGroupMemberRemoved
		}
		st, err := m.commit(c, change{Event: ev, Subject: p.Group, Data: p.User}, p.Group,
			step(api.IntentHostGroupMember, p.Group, api.HostMember{User: p.User, Present: add}))
		if err != nil {
			return nil, err
		}
		return result(st, fmt.Sprintf("%s: %s %s", which, p.Group, p.User)), nil
	}
}
