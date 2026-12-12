// Package account implements login users (human and bot), sudo grants and
// airctl-owned groups.
package account

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	acct "github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// SudoGroup is the group a sudo grant adds.
const SudoGroup = "sudo"

// Contract declares the module to the composition root. Deleting a user
// publishes user.deleted; the key module forgets that user's keys.
var Contract = module.Contract{
	Module:   "account",
	Owns:     []string{"AccountRepo"},
	Requires: []module.Name{"sshkey.describer"},
	Emits:    []string{"user", "group"},
}

// Repo is what the module persists: the users and groups airctl manages.
type Repo = port.AccountRepo

// Keys describes a user's keys for user.show.
type Keys interface {
	Describe(ctx context.Context, user acct.User) ([]api.SSHKeyInfo, error)
}

// Module is the account use-case module.
type Module struct {
	Env     module.Env
	Store   port.UnitOfWork[Repo]
	Journal journal.Scope[Repo]
	// The host account ports this module changes, split by concern.
	Directory port.Directory
	Users     port.UserAdmin
	Groups    port.GroupAdmin
	Sudoers   port.Sudoers
	Keys      Keys
}

// Ops is the module's operation table. Deletions are irreversible and
// verified against the live state at recovery; everything else rolls
// back.
func (m *Module) Ops() []module.OpDef {
	user := func(_ context.Context, _ access.Subject, params any) (access.Resource, error) {
		var name string
		switch p := params.(type) {
		case *api.NameParams:
			name = p.Name
		case *api.UserCreateParams:
			name = p.Name
		}
		return access.Resource{Kind: access.User, Name: name, HostOwner: name}, nil
	}
	group := func(_ context.Context, _ access.Subject, params any) (access.Resource, error) {
		var name string
		switch p := params.(type) {
		case *api.NameParams:
			name = p.Name
		case *api.GroupMemberParams:
			name = p.Group
		}
		return access.Resource{Kind: access.Group, Name: name}, nil
	}
	admin, pub, j := access.AdminOnly, access.PublicRead, module.Journaled
	deleted := func(gone func(name string) bool, forget func(Repo, string) error) journal.Recoverer {
		return journal.Recoverer{Verify: func(_ context.Context, op port.Operation) (bool, journal.Change, error) {
			if !gone(op.Subject) {
				return false, journal.Change{}, nil
			}
			return true, m.Journal.Change(func(r Repo) error { return forget(r, op.Subject) }), nil
		}}
	}
	userGone := func(n string) bool { _, err := m.Directory.User(n); return errors.Is(err, fault.NotFound) }
	groupGone := func(n string) bool { _, err := m.Directory.Group(n); return errors.Is(err, fault.NotFound) }
	return []module.OpDef{
		{Op: api.OpUserCreate, Class: admin, Effect: j, Confirm: module.ConfirmClick, Resource: user, Handler: m.userCreate},
		{Op: api.OpUserDelete, Class: admin, Effect: j, Confirm: module.ConfirmHold, Resource: user, Handler: m.userDelete, Recover: deleted(userGone, forgetUser)},
		{Op: api.OpUserDisable, Class: admin, Effect: j, Confirm: module.ConfirmClick, Resource: user, Handler: m.userShell(api.OpUserDisable)},
		{Op: api.OpUserEnable, Class: admin, Effect: j, Confirm: module.ConfirmClick, Resource: user, Handler: m.userShell(api.OpUserEnable)},
		{Op: api.OpUserList, Class: pub, Effect: module.Read, Resource: module.NoResource, Handler: m.userList},
		{Op: api.OpUserShow, Class: pub, Effect: module.Read, Resource: user, Handler: m.userShow},
		{Op: api.OpUserSudoGrant, Class: admin, Effect: j, Confirm: module.ConfirmHold, Resource: user, Handler: m.grantSudo},
		{Op: api.OpUserSudoRevoke, Class: admin, Effect: j, Confirm: module.ConfirmHold, Resource: user, Handler: m.revokeSudo},
		{Op: api.OpGroupCreate, Class: admin, Effect: j, Confirm: module.ConfirmClick, Resource: group, Handler: m.groupCreate},
		{Op: api.OpGroupDelete, Class: admin, Effect: j, Confirm: module.ConfirmHold, Resource: group, Handler: m.groupDelete,
			Recover: deleted(groupGone, func(r Repo, n string) error { return r.RemoveGroup(n) })},
		{Op: api.OpGroupAddMember, Class: admin, Effect: j, Confirm: module.ConfirmClick, Resource: group, Handler: m.member(api.OpGroupAddMember)},
		{Op: api.OpGroupRemoveMember, Class: admin, Effect: j, Confirm: module.ConfirmHold, Resource: group, Handler: m.member(api.OpGroupRemoveMember)},
		{Op: api.OpGroupList, Class: pub, Effect: module.Read, Resource: module.NoResource, Handler: m.groupList},
	}
}

func forgetUser(tx Repo, name string) error {
	err := tx.DeleteUser(name)
	if errors.Is(err, fault.NotFound) {
		return nil
	}
	return err
}

func (m *Module) publish(ctx context.Context, kind event.Kind, subject, data string) {
	if m.Env.Events != nil {
		m.Env.Events.Publish(ctx, kind, subject, data)
	}
}

// managedUser returns the live account of a user airctl manages.
func (m *Module) managedUser(ctx context.Context, p *module.Call, name string) (acct.User, acct.Record, error) {
	if err := validate.UserName(name, "user"); err != nil {
		return acct.User{}, acct.Record{}, err
	}
	if acct.ReservedUsers[name] || name == m.Env.OpsUser {
		return acct.User{}, acct.Record{}, fault.New(fault.Denied, "user %s is reserved", name)
	}
	if name == p.Subject.User {
		return acct.User{}, acct.Record{}, fault.New(fault.Conflict, "refusing to change your own account")
	}
	var rec acct.Record
	err := m.Store.Read(ctx, func(tx Repo) error { var err error; rec, err = tx.GetUser(name); return err })
	if errors.Is(err, fault.NotFound) {
		return acct.User{}, acct.Record{}, fault.New(fault.Denied, "user %s is not managed by airctl", name)
	}
	if err != nil {
		return acct.User{}, acct.Record{}, err
	}
	u, err := m.Directory.User(name)
	if err != nil {
		return acct.User{}, rec, fault.New(fault.NotFound, "user %s does not exist", name)
	}
	if u.UID < 1000 && rec.Kind != acct.KindSystem {
		return acct.User{}, rec, fault.New(fault.Denied, "user %s is a system account", name)
	}
	return u, rec, nil
}

// loginManaged is managedUser for login-only operations (shell, sudo):
// service accounts never log in.
func (m *Module) loginManaged(ctx context.Context, p *module.Call, name string) (acct.User, acct.Record, error) {
	u, rec, err := m.managedUser(ctx, p, name)
	if err == nil && rec.Kind == acct.KindSystem {
		return u, rec, fault.New(fault.Invalid, "user %s is a service account; it never logs in or gets sudo", name)
	}
	return u, rec, err
}

func (m *Module) isMember(group, user string) bool {
	g, err := m.Directory.Group(group)
	if err != nil {
		return false
	}
	for _, x := range g.Members {
		if x == user {
			return true
		}
	}
	return false
}

func (m *Module) userCreate(c *module.Call) (any, error) {
	p := c.Params.(*api.UserCreateParams)
	kind := p.Kind
	if kind == "" {
		kind = acct.KindHuman
	}
	if kind != acct.KindHuman && kind != acct.KindBot && kind != acct.KindSystem {
		return nil, fault.New(fault.Invalid, "kind must be human, bot or system")
	}
	if err := validate.UserName(p.Name, "user"); err != nil {
		return nil, err
	}
	if acct.ReservedUsers[p.Name] || acct.PrivilegedGroups[p.Name] || p.Name == m.Env.OpsUser {
		return nil, fault.New(fault.Denied, "user name %s is reserved", p.Name)
	}
	if _, err := m.Directory.User(p.Name); err == nil {
		return nil, fault.New(fault.Conflict, "user %s already exists", p.Name)
	}
	if _, err := m.Directory.Group(p.Name); err == nil {
		return nil, fault.New(fault.Conflict, "a group named %s already exists", p.Name)
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpUserCreate), p.Name, c.Subject.UID, p, func(tx Repo) error {
		if _, err := tx.GetUser(p.Name); err == nil {
			return fault.New(fault.Conflict, "user %s already recorded", p.Name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	createBots := false
	if kind == acct.KindBot {
		if _, err := m.Directory.Group(acct.BotsGroup); errors.Is(err, fault.NotFound) {
			createBots = true
		}
	}
	var undo []journal.Step
	if createBots {
		undo = append(undo, journal.NewStep(undoGroupDelete, acct.BotsGroup))
	}
	undo = append(undo, journal.NewStep(undoUserDelete, p.Name))
	if kind == acct.KindBot {
		undo = append(undo, journal.NewStep(undoMemberRemove, membership{acct.BotsGroup, p.Name}))
	}
	if err := op.Undo(c.Ctx, undo...); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if createBots {
		if err := m.Groups.CreateGroup(c.Ctx, acct.BotsGroup); err != nil {
			return fail(err)
		}
	}
	create := m.Users.CreateUser
	if kind == acct.KindSystem {
		create = m.Users.CreateSystemUser
	}
	if err := create(c.Ctx, p.Name); err != nil {
		return fail(err)
	}
	if kind == acct.KindBot {
		if err := m.Groups.AddMember(c.Ctx, acct.BotsGroup, p.Name); err != nil {
			return fail(err)
		}
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	u, err := m.Directory.User(p.Name)
	if err != nil {
		return fail(err)
	}
	if kind == acct.KindSystem {
		if u.UID == 0 || u.UID >= 1000 || u.Shell != acct.NoLoginShell {
			return fail(fmt.Errorf("created service account %s has uid %d shell %s; refusing", p.Name, u.UID, u.Shell))
		}
	} else if u.UID < 1000 || u.Shell != acct.LoginShell {
		return fail(fmt.Errorf("created user %s has uid %d shell %s; refusing", p.Name, u.UID, u.Shell))
	}
	groups, _ := m.Directory.GroupsOf(p.Name)
	for _, g := range groups {
		if acct.PrivilegedGroups[g] {
			return fail(fmt.Errorf("created user %s landed in privileged group %s", p.Name, g))
		}
	}
	now := m.Env.Now().Unix()
	err = m.Journal.Commit(c.Ctx, op, func(tx Repo) error {
		if createBots {
			if err := tx.AddGroup(acct.BotsGroup, now); err != nil {
				return err
			}
		}
		return tx.PutUser(acct.Record{Name: p.Name, Kind: kind, CreatedAt: now})
	})
	if err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "user.created", p.Name, kind)
	if kind == acct.KindSystem {
		return api.OpResult{OpID: op.ID(), Message: fmt.Sprintf("service account %s created (uid %d, group %s, no login)", p.Name, u.UID, p.Name)}, nil
	}
	return api.OpResult{OpID: op.ID(), Message: fmt.Sprintf("%s user %s created (uid %d, password locked; add a key with sshkey add)", kind, p.Name, u.UID)}, nil
}

func (m *Module) userDelete(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	u, _, err := m.managedUser(c.Ctx, c, name)
	if err != nil {
		return nil, err
	}
	if m.isMember(SudoGroup, name) {
		return nil, fault.New(fault.Conflict, "user %s has sudo; revoke it first", name)
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpUserDelete), name, c.Subject.UID, map[string]any{"uid": u.UID}, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.Users.DeleteUser(c.Ctx, name); err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	if _, err := m.Directory.User(name); err == nil {
		return fail(fmt.Errorf("user %s still exists after userdel", name))
	}
	if err := m.Journal.Commit(c.Ctx, op, func(tx Repo) error { return forgetUser(tx, name) }); err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "user.deleted", name, "")
	return api.OpResult{OpID: op.ID(), Message: "user " + name + " and home deleted"}, nil
}

func (m *Module) userShell(which api.Op) module.Handler {
	return func(c *module.Call) (any, error) {
		name := c.Params.(*api.NameParams).Name
		u, _, err := m.loginManaged(c.Ctx, c, name)
		if err != nil {
			return nil, err
		}
		want := acct.LoginShell
		if which == api.OpUserDisable {
			want = acct.NoLoginShell
		}
		if u.Shell == want {
			return api.OpResult{Message: "user " + name + " already " + map[bool]string{true: "disabled", false: "enabled"}[which == api.OpUserDisable]}, nil
		}
		op, err := m.Journal.Begin(c.Ctx, string(which), name, c.Subject.UID, map[string]string{"shell": want}, nil)
		if err != nil {
			return nil, err
		}
		c.OpID = op.ID()
		fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
		if err := op.Undo(c.Ctx, journal.NewStep(undoUserShell, userShell{name, u.Shell})); err != nil {
			return fail(err)
		}
		if err := op.Prepared(c.Ctx); err != nil {
			return fail(err)
		}
		if err := m.Users.SetShell(c.Ctx, name, want); err != nil {
			return fail(err)
		}
		if err := op.Applied(c.Ctx); err != nil {
			return fail(err)
		}
		if err := op.Commit(c.Ctx); err != nil {
			return fail(err)
		}
		m.publish(c.Ctx, event.Kind(which), name, want)
		return api.OpResult{OpID: op.ID(), Message: "user " + name + " shell set to " + want}, nil
	}
}

func (m *Module) sudoersPath(name string) string { return m.Sudoers.SudoersPath(name) }

func (m *Module) grantSudo(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	if _, _, err := m.loginManaged(c.Ctx, c, name); err != nil {
		return nil, err
	}
	content := []byte(name + " ALL=(ALL) NOPASSWD:ALL\n")
	op, err := m.Journal.Begin(c.Ctx, string(api.OpUserSudoGrant), name, c.Subject.UID, nil, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	restore, err := op.BackupFile(m.sudoersPath(name))
	if err != nil {
		return fail(err)
	}
	undo := []journal.Step{restore}
	if !m.isMember(SudoGroup, name) {
		undo = append(undo, journal.NewStep(undoMemberRemove, membership{SudoGroup, name}))
	}
	if err := op.Undo(c.Ctx, undo...); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.Sudoers.WriteSudoers(c.Ctx, name, content); err != nil {
		return fail(err)
	}
	if !m.isMember(SudoGroup, name) {
		if err := m.Groups.AddMember(c.Ctx, SudoGroup, name); err != nil {
			return fail(err)
		}
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	if err := op.Commit(c.Ctx); err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "user.sudo_granted", name, "")
	return api.OpResult{OpID: op.ID(), Message: "sudo granted to " + name + " (sudo group + " + m.sudoersPath(name) + ")"}, nil
}

func (m *Module) revokeSudo(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	if _, _, err := m.managedUser(c.Ctx, c, name); err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpUserSudoRevoke), name, c.Subject.UID, nil, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	restore, err := op.BackupFile(m.sudoersPath(name))
	if err != nil {
		return fail(err)
	}
	member := m.isMember(SudoGroup, name)
	var undo []journal.Step
	if member {
		undo = append(undo, journal.NewStep(undoMemberAdd, membership{SudoGroup, name}))
	}
	undo = append(undo, restore)
	if err := op.Undo(c.Ctx, undo...); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if member {
		if err := m.Groups.RemoveMember(c.Ctx, SudoGroup, name); err != nil {
			return fail(err)
		}
	}
	if err := m.Sudoers.RemoveSudoers(name); err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	if err := op.Commit(c.Ctx); err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "user.sudo_revoked", name, "")
	return api.OpResult{OpID: op.ID(), Message: "sudo revoked from " + name}, nil
}

func (m *Module) userInfo(ctx context.Context, u acct.User, recs map[string]acct.Record) api.UserInfo {
	groups, _ := m.Directory.GroupsOf(u.Name)
	r, managed := recs[u.Name]
	kind := r.Kind
	if !managed {
		kind = acct.KindHuman
		if slices.Contains(groups, acct.BotsGroup) {
			kind = acct.KindBot
		}
	}
	return api.UserInfo{Name: u.Name, UID: u.UID, Kind: kind, Managed: managed, Shell: u.Shell, Disabled: u.IsDisabled(), Groups: groups}
}

func (m *Module) userRecords(ctx context.Context) (map[string]acct.Record, error) {
	out := map[string]acct.Record{}
	err := m.Store.Read(ctx, func(tx Repo) error {
		rs, err := tx.ListUsers()
		for _, r := range rs {
			out[r.Name] = r
		}
		return err
	})
	return out, err
}

// loginUser reports whether u is an ordinary login account (uid 1000..59999)
// or the ops account.
func (m *Module) loginUser(u acct.User) bool {
	return (u.UID >= 1000 && u.UID < 60000) || u.Name == m.Env.OpsUser
}

func (m *Module) userList(c *module.Call) (any, error) {
	p := c.Params.(*api.UserListParams)
	if p.Kind != "" && p.Kind != acct.KindHuman && p.Kind != acct.KindBot && p.Kind != acct.KindSystem {
		return nil, fault.New(fault.Invalid, "kind must be human, bot or system")
	}
	recs, err := m.userRecords(c.Ctx)
	if err != nil {
		return nil, err
	}
	users, err := m.Directory.Users()
	if err != nil {
		return nil, err
	}
	out := []api.UserInfo{}
	for _, u := range users {
		if !m.loginUser(u) && recs[u.Name].Name == "" {
			continue
		}
		ui := m.userInfo(c.Ctx, u, recs)
		if p.Kind != "" && ui.Kind != p.Kind {
			continue
		}
		if p.Group != "" && !slices.Contains(ui.Groups, p.Group) {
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
	u, err := m.Directory.User(name)
	if err != nil {
		return nil, fault.New(fault.NotFound, "user %s does not exist", name)
	}
	recs, err := m.userRecords(c.Ctx)
	if err != nil {
		return nil, err
	}
	ui := m.userInfo(c.Ctx, u, recs)
	if m.loginUser(u) && c.Grant.Decision.Scope != access.ScopePublic {
		if ks, err := m.Keys.Describe(c.Ctx, u); err == nil {
			ui.Keys = ks
		}
	}
	return ui, nil
}

// ---- groups ----

func (m *Module) managedGroup(ctx context.Context, name string) error {
	if err := validate.UserName(name, "group"); err != nil {
		return err
	}
	if acct.PrivilegedGroups[name] {
		return fault.New(fault.Unsafe, "group %s is privileged and never managed through airctl", name)
	}
	var ok bool
	if err := m.Store.Read(ctx, func(tx Repo) error { var err error; ok, err = tx.HasGroup(name); return err }); err != nil {
		return err
	}
	if !ok {
		return fault.New(fault.Denied, "group %s was not created by airctl", name)
	}
	return nil
}

func (m *Module) groupCreate(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	if err := validate.UserName(name, "group"); err != nil {
		return nil, err
	}
	if acct.PrivilegedGroups[name] || acct.ReservedUsers[name] || name == m.Env.OpsGroup {
		return nil, fault.New(fault.Denied, "group name %s is reserved", name)
	}
	if _, err := m.Directory.Group(name); err == nil {
		return nil, fault.New(fault.Conflict, "group %s already exists", name)
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpGroupCreate), name, c.Subject.UID, nil, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	if err := op.Undo(c.Ctx, journal.NewStep(undoGroupDelete, name)); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.Groups.CreateGroup(c.Ctx, name); err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.Journal.Commit(c.Ctx, op, func(tx Repo) error { return tx.AddGroup(name, m.Env.Now().Unix()) }); err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "group.created", name, "")
	return api.OpResult{OpID: op.ID(), Message: "group " + name + " created"}, nil
}

func (m *Module) groupDelete(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	if err := m.managedGroup(c.Ctx, name); err != nil {
		return nil, err
	}
	g, err := m.Directory.Group(name)
	if err != nil {
		return nil, fault.New(fault.NotFound, "group %s does not exist", name)
	}
	users, _ := m.Directory.Users()
	for _, u := range users {
		if u.GID == g.GID {
			return nil, fault.New(fault.Conflict, "group %s is the primary group of %s", name, u.Name)
		}
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpGroupDelete), name, c.Subject.UID, map[string]any{"members": g.Members}, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.Groups.DeleteGroup(c.Ctx, name); err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.Journal.Commit(c.Ctx, op, func(tx Repo) error { return tx.RemoveGroup(name) }); err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "group.deleted", name, "")
	return api.OpResult{OpID: op.ID(), Message: "group " + name + " deleted"}, nil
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
		u, err := m.Directory.User(p.User)
		if err != nil {
			return nil, fault.New(fault.NotFound, "user %s does not exist", p.User)
		}
		if u.UID < 1000 && p.User != m.Env.OpsUser {
			return nil, fault.New(fault.Denied, "user %s is a system account", p.User)
		}
		in := m.isMember(p.Group, p.User)
		add := which == api.OpGroupAddMember
		if in == add {
			return api.OpResult{Message: "no change"}, nil
		}
		op, err := m.Journal.Begin(c.Ctx, string(which), p.Group, c.Subject.UID, p, nil)
		if err != nil {
			return nil, err
		}
		c.OpID = op.ID()
		fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
		kind := undoMemberRemove
		if !add {
			kind = undoMemberAdd
		}
		step := journal.NewStep(kind, membership{p.Group, p.User})
		if err := op.Undo(c.Ctx, step); err != nil {
			return fail(err)
		}
		if err := op.Prepared(c.Ctx); err != nil {
			return fail(err)
		}
		if add {
			err = m.Groups.AddMember(c.Ctx, p.Group, p.User)
		} else {
			err = m.Groups.RemoveMember(c.Ctx, p.Group, p.User)
		}
		if err != nil {
			return fail(err)
		}
		if err := op.Applied(c.Ctx); err != nil {
			return fail(err)
		}
		if err := op.Commit(c.Ctx); err != nil {
			return fail(err)
		}
		m.publish(c.Ctx, event.Kind(which), p.Group, p.User)
		return api.OpResult{OpID: op.ID(), Message: fmt.Sprintf("%s: %s %s", which, p.Group, p.User)}, nil
	}
}

func (m *Module) groupList(c *module.Call) (any, error) {
	managed := map[string]bool{}
	if err := m.Store.Read(c.Ctx, func(tx Repo) error {
		gs, err := tx.ListGroups()
		for _, g := range gs {
			managed[g] = true
		}
		return err
	}); err != nil {
		return nil, err
	}
	gs, err := m.Directory.Groups()
	if err != nil {
		return nil, err
	}
	out := []api.GroupInfo{}
	for _, g := range gs {
		if !managed[g.Name] && (g.GID < 1000 || g.GID >= 60000) && g.Name != SudoGroup && g.Name != m.Env.OpsGroup {
			continue
		}
		members := g.Members
		if members == nil {
			members = []string{}
		}
		out = append(out, api.GroupInfo{Name: g.Name, GID: g.GID, Managed: managed[g.Name], Members: members})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
