// Package account is the control service's host account module: login users
// (human and bot), service accounts, sudo grants and airctl-owned groups.
// What airctl created is business data in ctl.db (host_users,
// host_groups); every change to the machine is one plan of host.* intents
// sent to the host agent, and the record follows only after the plan
// committed (pending change, control/app/machine). Machine facts (passwd,
// group) come from the host agent (state.accounts).
package account

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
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
		{Op: api.OpHostUserShow, Meta: auth, Effect: r, Resource: userResource, Handler: m.userShow, Fields: []string{"name", "uid", "kind", "managed", "shell", "disabled", "groups", "keys"}},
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
	return policy.HostOwnedResource(policy.HostUser, name, name), nil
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

// facts are the host's users and groups as the host agent reports them.
type facts struct {
	users  map[string]api.HostUserFact
	groups map[string]api.HostGroupFact
	all    api.StateAccountsResult
}

func (m *Module) facts(ctx context.Context) (facts, error) {
	res, err := m.Machine.Accounts(ctx)
	if err != nil {
		return facts{}, err
	}
	f := facts{users: map[string]api.HostUserFact{}, groups: map[string]api.HostGroupFact{}, all: res}
	for _, u := range res.Users {
		f.users[u.Name] = u
	}
	for _, g := range res.Groups {
		f.groups[g.Name] = g
	}
	return f, nil
}

// groupsOf lists the groups of a user: its primary group and the groups
// it is a member of, sorted.
func (f facts) groupsOf(name string) []string {
	u, ok := f.users[name]
	out := []string{}
	for _, g := range f.all.Groups {
		if ok && g.GID == u.GID || slices.Contains(g.Members, name) {
			out = append(out, g.Name)
		}
	}
	return out
}

func (f facts) isMember(group, user string) bool {
	g, ok := f.groups[group]
	return ok && slices.Contains(g.Members, user)
}

func disabled(shell string) bool {
	switch shell {
	case "/usr/sbin/nologin", "/sbin/nologin", "/bin/false", "/usr/bin/false":
		return true
	}
	return false
}

// managedUser returns the live account of a user airctl created.
func (m *Module) managedUser(c *module.Call, f facts, name string) (api.HostUserFact, port.HostAccount, error) {
	if err := validate.UserName(name, "user"); err != nil {
		return api.HostUserFact{}, port.HostAccount{}, err
	}
	h, err := m.Machine.Host(c.Ctx)
	if err != nil {
		return api.HostUserFact{}, port.HostAccount{}, err
	}
	if validate.ReservedUsers[name] || name == h.OpsUser {
		return api.HostUserFact{}, port.HostAccount{}, fault.User(fault.Denied, "err.detail.host.user_is_reserved", map[string]string{"user": fmt.Sprint(name)}, "user %s is reserved", name)
	}
	if name == c.Caller.Host {
		return api.HostUserFact{}, port.HostAccount{}, fault.User(fault.Conflict, "err.detail.identity.refusing_to_change_your_own_account", nil, "refusing to change your own account")
	}
	var rec port.HostAccount
	err = m.Store.Read(c.Ctx, func(tx Repo) error { var err error; rec, err = tx.GetHostAccount(name); return err })
	if errors.Is(err, fault.NotFound) {
		return api.HostUserFact{}, rec, fault.User(fault.Denied, "err.detail.identity.user_is_not_managed_by_aircreach", map[string]string{"user": fmt.Sprint(name)}, "user %s is not managed by AirCreach", name)
	}
	if err != nil {
		return api.HostUserFact{}, rec, err
	}
	u, ok := f.users[name]
	if !ok {
		return u, rec, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "user", "name": fmt.Sprint(name)}, "user %s does not exist", name)
	}
	if u.UID < 1000 && rec.Kind != validate.KindSystem {
		return u, rec, fault.User(fault.Denied, "err.detail.identity.user_is_a_system_account", map[string]string{"user": fmt.Sprint(name)}, "user %s is a system account", name)
	}
	return u, rec, nil
}

// loginManaged is managedUser for login-only operations (shell, sudo):
// service accounts never log in.
func (m *Module) loginManaged(c *module.Call, f facts, name string) (api.HostUserFact, port.HostAccount, error) {
	u, rec, err := m.managedUser(c, f, name)
	if err == nil && rec.Kind == validate.KindSystem {
		return u, rec, fault.User(fault.Invalid, "err.detail.identity.user_service_account_never_logs_gets", map[string]string{"user": fmt.Sprint(name)}, "user %s is a service account; it never logs in or gets sudo", name)
	}
	return u, rec, err
}

// managedGroup refuses a group airctl did not create.
func (m *Module) managedGroup(ctx context.Context, name string) error {
	if err := validate.UserName(name, "group"); err != nil {
		return err
	}
	if validate.PrivilegedGroups[name] {
		return fault.User(fault.SafetyCheck, "err.detail.identity.group_privileged_never_managed_through_aircreach", map[string]string{"group": fmt.Sprint(name)}, "group %s is privileged and never managed through AirCreach", name)
	}
	var ok bool
	if err := m.Store.Read(ctx, func(tx Repo) error { var err error; ok, err = tx.HasHostGroup(name); return err }); err != nil {
		return err
	}
	if !ok {
		return fault.User(fault.Denied, "err.detail.identity.group_was_not_created_by_aircreach", map[string]string{"group": fmt.Sprint(name)}, "group %s was not created by AirCreach", name)
	}
	return nil
}

func hostUserItems() *module.ListItems {
	return module.SliceItems(api.OpHostUserShow, policy.HostUser, func(u api.UserInfo) string { return u.Name })
}

func groupItems() *module.ListItems {
	return module.SliceItems(api.OpGroupList, policy.Group, func(g api.GroupInfo) string { return g.Name })
}
