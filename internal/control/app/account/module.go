// Package account is the control service's host account module: login users
// (human and bot), service accounts, sudo grants and groups. What airctl
// created is a creation trace in ctl.db (host_users, host_groups); the
// live machine is the authority. Every change to the machine is one plan
// of host.* intents sent to the host agent, and the record follows only
// after the plan committed (pending change, control/app/machine). Machine
// facts (passwd, group, sudo) come from the host agent (state.accounts).
package account

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	acct "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Kind is the kind of the module's pending changes.
const Kind = "account"

// Repo is what the module persists: the users and groups airctl created,
// and the pending changes it finishes; a deleted user's key records go in
// the same transaction as its account record.
type Repo interface {
	port.HostAccountRepo
	port.PendingRepo
	DeleteKeys(user string) error
}

// Machine reads what the host agent reports.
type Machine interface {
	Accounts(ctx context.Context) (api.StateAccountsResult, error)
	Host(ctx context.Context) (api.StateHostResult, error)
}

// Plans sends a request's plan (control/app/machine.Planner).
type Plans interface {
	Change(c *module.Call, f module.Finisher, kind string, data []byte, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error)
}

// Events publishes business events after a change committed.
type Events = module.EventPublisher

// Keys describes a user's SSH keys (control/app/sshkey).
type Keys interface {
	Describe(ctx context.Context, user string) ([]api.SSHKeyInfo, error)
}

// Unbinder unbinds the sign-in accounts bound to a deleted host user
// (control/app/identity).
type Unbinder interface {
	HostUserDeleted(ctx context.Context, name string) error
}

// Module is the account module of the control plane.
type Module struct {
	Env     module.Env
	Store   port.UnitOfWork[Repo]
	Planner Plans
	Machine Machine
	Events  Events
	Unbind  Unbinder
	Keys    Keys
}

// Name is the module name.
func (m *Module) Name() string { return "account" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	auth := policy.OpMeta{Mode: policy.ModeAuthorized}
	explicit := policy.OpMeta{Mode: policy.ModeAuthorized, ExplicitOnly: true}
	r, w := module.Read, module.Write
	standard, critical := api.ConfirmStandard, api.ConfirmCritical
	return []module.OpDef{
		{Op: api.OpHostUserCreate, Meta: auth, Effect: w, Confirm: standard, Resource: userResource, Handler: m.userCreate},
		{Op: api.OpHostUserDelete, Meta: auth, Effect: w, Confirm: critical, Resource: userResource, Handler: m.userDelete},
		{Op: api.OpHostUserDisable, Meta: auth, Effect: w, Confirm: standard, Resource: userResource, Handler: m.userShell(api.OpHostUserDisable)},
		{Op: api.OpHostUserEnable, Meta: auth, Effect: w, Confirm: standard, Resource: userResource, Handler: m.userShell(api.OpHostUserEnable)},
		{Op: api.OpHostUserList, Meta: auth, Effect: r, Resource: module.NoResource, Handler: m.userList, Items: hostUserItems()},
		{Op: api.OpHostUserShow, Meta: auth, Effect: r, Resource: userResource, Handler: m.userShow, Fields: []string{"name", "uid", "kind", "manageable", "login", "shell", "disabled", "can_shell", "can_sudo", "can_keys", "can_join_group", "deny", "sudo_deny", "keys_deny", "groups", "keys"}},
		{Op: api.OpHostUserSudoGrant, Meta: explicit, Effect: w, Confirm: critical, Resource: userResource, Handler: m.grantSudo},
		{Op: api.OpHostUserSudoRevoke, Meta: explicit, Effect: w, Confirm: critical, Resource: userResource, Handler: m.revokeSudo},
		{Op: api.OpGroupCreate, Meta: auth, Effect: w, Confirm: standard, Resource: groupResource, Handler: m.groupCreate},
		{Op: api.OpGroupDelete, Meta: auth, Effect: w, Confirm: critical, Resource: groupResource, Handler: m.groupDelete},
		{Op: api.OpGroupMemberAdd, Meta: auth, Effect: w, Confirm: standard, Resource: groupResource, Handler: m.member(api.OpGroupMemberAdd)},
		{Op: api.OpGroupMemberRemove, Meta: auth, Effect: w, Confirm: critical, Resource: groupResource, Handler: m.member(api.OpGroupMemberRemove)},
		{Op: api.OpGroupList, Meta: auth, Effect: r, Resource: module.NoResource, Handler: m.groupList, Items: groupItems()},
	}
}

func userResource(_ context.Context, _ module.Caller, params any) (policy.Resource, error) {
	var name string
	switch p := params.(type) {
	case *api.NameParams:
		name = p.Name
	case *api.UserCreateParams:
		name = p.Name
	}
	return policy.NamedResource(policy.HostUser, name), nil
}

func groupResource(_ context.Context, _ module.Caller, params any) (policy.Resource, error) {
	var name string
	switch p := params.(type) {
	case *api.NameParams:
		name = p.Name
	case *api.GroupMemberParams:
		name = p.Group
	}
	return policy.NamedResource(policy.Group, name), nil
}

type facts struct {
	users  map[string]acct.UserFact
	groups map[string]acct.GroupFact
	allU   []acct.UserFact
	allG   []acct.GroupFact
}

func (m *Module) facts(ctx context.Context) (facts, error) {
	res, err := m.Machine.Accounts(ctx)
	if err != nil {
		return facts{}, err
	}
	us, gs := module.MapAccounts(res)
	f := facts{users: map[string]acct.UserFact{}, groups: map[string]acct.GroupFact{}, allU: us, allG: gs}
	for _, u := range us {
		f.users[u.Name] = u
	}
	for _, g := range gs {
		f.groups[g.Name] = g
	}
	return f, nil
}

func (f facts) isMember(group, user string) bool {
	g, ok := f.groups[group]
	if !ok {
		return false
	}
	for _, m := range g.Members {
		if m == user {
			return true
		}
	}
	u, ok := f.users[user]
	return ok && u.GID == g.GID
}

func (m *Module) layout(ctx context.Context) (acct.Layout, error) {
	h, err := m.Machine.Host(ctx)
	if err != nil {
		return acct.Layout{}, err
	}
	return acct.Layout{OpsUser: h.OpsUser, OpsGroup: h.OpsGroup}, nil
}

func (m *Module) records(ctx context.Context) (map[string]port.HostAccount, error) {
	out := map[string]port.HostAccount{}
	err := m.Store.Read(ctx, func(tx Repo) error {
		rs, err := tx.ListHostAccounts()
		for _, r := range rs {
			out[r.Name] = r
		}
		return err
	})
	return out, err
}

func (m *Module) viewUser(ctx context.Context, f facts, name string) (acct.UserFact, acct.UserView, port.HostAccount, error) {
	if err := validate.UserName(name, "user"); err != nil {
		return acct.UserFact{}, acct.UserView{}, port.HostAccount{}, err
	}
	u, ok := f.users[name]
	if !ok {
		return u, acct.UserView{}, port.HostAccount{}, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "user", "name": fmt.Sprint(name)}, "user %s does not exist", name)
	}
	lay, err := m.layout(ctx)
	if err != nil {
		return u, acct.UserView{}, port.HostAccount{}, err
	}
	recs, err := m.records(ctx)
	if err != nil {
		return u, acct.UserView{}, port.HostAccount{}, err
	}
	rec := recs[name]
	return u, acct.ViewUser(u, module.OriginOf(recs, name), lay), rec, nil
}

func refuseSudo(name string, v acct.UserView) error {
	if v.CanSudo {
		return nil
	}
	if v.Disabled {
		return fault.User(fault.Invalid, "err.detail.identity.user_disabled_cannot_get_sudo", map[string]string{"user": fmt.Sprint(name)}, "user %s is disabled; it cannot get sudo", name)
	}
	if v.Kind == validate.KindSystem || !v.Login {
		return fault.User(fault.Invalid, "err.detail.identity.user_service_account_never_logs_gets", map[string]string{"user": fmt.Sprint(name)}, "user %s is a service account; it never logs in or gets sudo", name)
	}
	return fault.User(fault.Invalid, "err.detail.identity.user_not_login_cannot_get_sudo", map[string]string{"user": fmt.Sprint(name)}, "user %s cannot log in; it cannot get sudo", name)
}

func refuseView(v acct.UserView) error {
	switch v.Deny {
	case acct.DenyReserved, acct.DenyOps:
		return fault.User(fault.Denied, "err.detail.host.user_is_reserved", map[string]string{"user": fmt.Sprint(v.Name)}, "user %s is reserved", v.Name)
	case acct.DenySystem:
		return fault.User(fault.Denied, "err.detail.identity.user_is_a_system_account", map[string]string{"user": fmt.Sprint(v.Name)}, "user %s is a system account", v.Name)
	}
	if !v.Manageable {
		return fault.User(fault.Denied, "err.detail.identity.user_is_a_system_account", map[string]string{"user": fmt.Sprint(v.Name)}, "user %s is a system account", v.Name)
	}
	return nil
}

func hostUserItems() *module.ListItems {
	return module.SliceItems(api.OpHostUserShow, policy.HostUser, func(u api.UserInfo) string { return u.Name })
}

func groupItems() *module.ListItems {
	return module.SliceItems(api.OpGroupList, policy.Group, func(g api.GroupInfo) string { return g.Name })
}
