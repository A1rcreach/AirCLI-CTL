// Package policy owns the access policy: the roles and their immutable
// versions (policy.show, policy.role.show/history, policy.role.create/
// edit/reset/rollback/delete). admin is locked; user starts at its factory
// template and is edited, reset and rolled back like a custom role. Every
// change appends a version and moves the role's pointer in one
// transaction, when the version in effect is the one the caller saw.
// Which roles an account holds belongs to app/identity; deciding access
// belongs to control/app/authz.
package policy

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Repo is what the module persists: the roles and their versions, and
// who holds a role that is to be deleted.
type Repo interface {
	port.PolicyRepo
	port.IdentityRepo
}

// Module is the policy use-case module.
type Module struct {
	Env   module.Env
	Store port.UnitOfWork[Repo]
	// Classes are the policy classes of every operation (the daemon's,
	// asked over the link, and the control plane's own): a rule may name
	// public reads and service operations only.
	Classes Classes
	// Notifier tells the administrators that the factory template of
	// user changed (CheckFactory).
	Notifier Notifier
}

// Notifier stores a notification once per event key
// (control/app/notify).
type Notifier interface {
	Notify(ctx context.Context, d dn.Draft, eventKey string) error
}

// CheckFactory runs at startup: when the factory template of user differs
// from the one the database noted, it notifies the administrators once
// (event and dedupe key policy.factory.user:<digest>, the ops a reset
// would add and drop) and notes the new digest. It never changes user's
// version in effect: adopting the template is an administrator's reset.
// The notice is stored before the digest is noted, so a crash in between
// repeats it next start and the event key keeps it single.
func (m *Module) CheckFactory(ctx context.Context) error {
	rules := policy.UserFactory()
	d := policy.Digest(rules)
	var noted string
	var cur policy.Version
	if err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		if noted, err = tx.FactoryNoted(); err != nil || noted == d {
			return err
		}
		r, err := tx.Role(policy.RoleUser)
		if err != nil {
			return err
		}
		cur, err = tx.Version(policy.RoleUser, r.Current)
		return err
	}); err != nil || noted == d {
		return err
	}
	added, dropped := diffOps(cur.Rules, rules)
	key := "policy.factory.user:" + d
	body := fmt.Sprintf("Version %d of role user is still in effect. A reset to the new template adds: %s; drops: %s.\nReview with: airctl policy role show user\nAdopt with: airctl policy role reset user --expect-version %d",
		cur.Version, list(added), list(dropped), cur.Version)
	if err := m.Notifier.Notify(ctx, dn.Draft{Topic: "policy.factory", Severity: dn.Info, Subject: policy.RoleUser,
		Title: "The factory template of role user changed", Body: body, Audience: dn.Audience{Kind: dn.Admins}, DedupeKey: key}, key); err != nil {
		return err
	}
	return m.Store.Write(ctx, func(tx Repo) error { return tx.NoteFactory(d) })
}

// diffOps is what replacing the rules have with want adds and drops.
func diffOps(have, want []policy.Rule) (added, dropped []string) {
	ops := func(rs []policy.Rule) map[string]bool {
		set := map[string]bool{}
		for _, r := range rs {
			for _, o := range r.Ops {
				set[o] = true
			}
		}
		return set
	}
	h, w := ops(have), ops(want)
	for o := range w {
		if !h[o] {
			added = append(added, o)
		}
	}
	for o := range h {
		if !w[o] {
			dropped = append(dropped, o)
		}
	}
	slices.Sort(added)
	slices.Sort(dropped)
	return added, dropped
}

func list(ops []string) string {
	if len(ops) == 0 {
		return "nothing"
	}
	return strings.Join(ops, ", ")
}

// Classes lists the operations' policy classes.
type Classes interface {
	Classes(ctx context.Context) (map[string]policy.Class, error)
}

// RoleExists checks that a role can be assigned.
func (m *Module) RoleExists(ctx context.Context, name string) error {
	return m.Store.Read(ctx, func(r Repo) error { _, err := r.Role(name); return err })
}

// Name is the module name.
func (m *Module) Name() string { return "policy" }

// Ops is the module's operation table. Its writes only touch ctl.db, one
// transaction each.
func (m *Module) Ops() []module.OpDef {
	sys, w, r := module.SystemResource, module.Write, module.Read
	return []module.OpDef{
		{Op: api.OpPolicyShow, Class: policy.AdminOnly, Effect: r, Resource: sys, Handler: m.policyShow},
		{Op: api.OpPolicyRoleShow, Class: policy.AdminOnly, Effect: r, Resource: sys, Handler: m.roleShow},
		{Op: api.OpPolicyRoleHistory, Class: policy.AdminOnly, Effect: r, Resource: sys, Handler: m.roleHistory},
		{Op: api.OpPolicyRoleCreate, Class: policy.AdminOnly, Effect: w, Confirm: module.ConfirmClick, Resource: sys, Handler: m.roleCreate},
		{Op: api.OpPolicyRoleEdit, Class: policy.AdminOnly, Effect: w, Confirm: module.ConfirmHold, Resource: sys, Handler: m.roleEdit},
		{Op: api.OpPolicyRoleReset, Class: policy.AdminOnly, Effect: w, Confirm: module.ConfirmHold, Resource: sys, Handler: m.roleReset},
		{Op: api.OpPolicyRoleRollback, Class: policy.AdminOnly, Effect: w, Confirm: module.ConfirmHold, Resource: sys, Handler: m.roleRollback},
		{Op: api.OpPolicyRoleDelete, Class: policy.AdminOnly, Effect: w, Confirm: module.ConfirmHold, Resource: sys, Handler: m.roleDelete},
	}
}

func roleAPI(r policy.Role) api.Role {
	return api.Role{Name: r.Name, Builtin: r.Builtin, Note: r.Note, Version: r.Current, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt}
}

func rulesAPI(rs []policy.Rule) []api.RoleRule {
	out := []api.RoleRule{}
	for _, r := range rs {
		out = append(out, api.RoleRule{Ops: r.Ops, Selector: api.ServiceSelector{Names: r.Selector.Names, Kinds: r.Selector.Kinds, PlainOnly: r.Selector.PlainOnly}})
	}
	return out
}

func versionAPI(v policy.Version) api.RoleVersion {
	return api.RoleVersion{Role: v.Role, Version: v.Version, Rules: rulesAPI(v.Rules), Digest: v.Digest, Source: v.Source,
		FactoryDigest: v.FactoryDigest, CreatedBy: v.CreatedBy, CreatedAt: v.CreatedAt}
}

func (m *Module) policyShow(c *module.Call) (any, error) {
	res := api.PolicyResult{Roles: []api.Role{}}
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		rs, err := tx.ListRoles()
		for _, r := range rs {
			res.Roles = append(res.Roles, roleAPI(r))
		}
		return err
	})
	return res, err
}

func (m *Module) roleShow(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	var res api.PolicyRoleResult
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		r, err := tx.Role(name)
		if err != nil {
			return err
		}
		res.Role = roleAPI(r)
		if r.Current == 0 {
			return nil
		}
		v, err := tx.Version(name, r.Current)
		if err != nil {
			return err
		}
		cur := versionAPI(v)
		res.Current = &cur
		return nil
	})
	return res, err
}

func (m *Module) roleHistory(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	res := api.PolicyRoleHistoryResult{Versions: []api.RoleVersion{}}
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		if _, err := tx.Role(name); err != nil {
			return err
		}
		vs, err := tx.Versions(name)
		for _, v := range vs {
			res.Versions = append(res.Versions, versionAPI(v))
		}
		return err
	})
	return res, err
}

func note(n string) error {
	if len(n) > 200 || strings.ContainsAny(n, "\n\r") {
		return fault.New(fault.Invalid, "note: one line, at most 200 characters")
	}
	return nil
}

// rules validates and canonicalizes rules a caller wrote.
func (m *Module) rules(ctx context.Context, in []api.RoleRule) ([]policy.Rule, error) {
	rs := make([]policy.Rule, 0, len(in))
	for _, r := range in {
		for _, n := range r.Selector.Names {
			if err := validate.ServiceName(n); err != nil {
				return nil, err
			}
		}
		rs = append(rs, policy.Rule{Ops: r.Ops, Selector: policy.ServiceSelector{Names: r.Selector.Names, Kinds: r.Selector.Kinds, PlainOnly: r.Selector.PlainOnly}})
	}
	classes, err := m.Classes.Classes(ctx)
	if err != nil {
		return nil, err
	}
	if err := policy.CheckRules(classes, rs); err != nil {
		return nil, fault.New(fault.Invalid, "%v", err)
	}
	return policy.Canonical(rs), nil
}

func (m *Module) roleCreate(c *module.Call) (any, error) {
	p := c.Params.(*api.PolicyRoleParams)
	if err := identity.ValidName(p.Name, "role"); err != nil {
		return nil, err
	}
	if policy.BuiltinRole(p.Name) {
		return nil, fault.New(fault.Invalid, "%s is a built-in role", p.Name)
	}
	if err := note(p.Note); err != nil {
		return nil, err
	}
	rules, err := m.rules(c.Ctx, p.Rules)
	if err != nil {
		return nil, err
	}
	now := m.Env.Now().Unix()
	v := policy.Version{Role: p.Name, Version: 1, Rules: rules, Digest: policy.Digest(rules), Source: policy.SourceEdit, CreatedBy: c.Caller.User, CreatedAt: now}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		if err := tx.CreateRole(policy.Role{Name: p.Name, Note: p.Note, CreatedBy: c.Caller.User, CreatedAt: now}, v); err != nil {
			return err
		}
		module.Crashpoint("ctl.policy:before-commit")
		return nil
	}); err != nil {
		return nil, err
	}
	module.Crashpoint("ctl.policy:after")
	return api.PolicyRoleVersionResult{Role: p.Name, Version: 1, Digest: v.Digest, Change: m.Change(nil, rules, 0)}, nil
}

// Change is the API form of what replacing have with want does for
// accounts holders.
func (m *Module) Change(have, want []policy.Rule, accounts int64) api.RoleChange {
	added, removed := policy.Change(have, want)
	return api.RoleChange{Added: rulesAPI(added), Removed: rulesAPI(removed), Accounts: accounts}
}

// publish appends the next version of a role in one transaction, when
// the version in effect is still expect; next builds it from the role's
// versions read in the same transaction. The answer says what changed
// for how many holders; a dry run computes the same in a read
// transaction and writes nothing.
func (m *Module) publish(c *module.Call, name string, expect int64, dry bool, next func(tx Repo) (policy.Version, error)) (any, error) {
	if name == policy.RoleAdmin {
		return nil, fault.New(fault.Invalid, "admin is locked: it has no rules to change")
	}
	if expect <= 0 {
		return nil, fault.New(fault.Invalid, "expect_version: the version in effect you are changing is required")
	}
	var v policy.Version
	var change api.RoleChange
	run := m.Store.Write
	if dry {
		run = m.Store.Read
	}
	if err := run(c.Ctx, func(tx Repo) error {
		r, err := tx.Role(name)
		if err != nil {
			return err
		}
		if r.Current != expect {
			return fault.New(fault.Conflict, "role %s is at version %d, not %d: show it again and retry", name, r.Current, expect)
		}
		if v, err = next(tx); err != nil {
			return err
		}
		cur, err := tx.Version(name, r.Current)
		if err != nil {
			return err
		}
		holders, err := tx.Assignments()
		if err != nil {
			return err
		}
		var n int64
		for _, roles := range holders {
			if slices.Contains(roles, name) {
				n++
			}
		}
		change = m.Change(cur.Rules, v.Rules, n)
		if dry {
			v.Version = r.Current + 1
			return nil
		}
		v.Role, v.Version, v.Digest, v.CreatedBy, v.CreatedAt = name, r.Current+1, policy.Digest(v.Rules), c.Caller.User, m.Env.Now().Unix()
		if name == policy.RoleUser {
			v.FactoryDigest = policy.Digest(policy.UserFactory())
		}
		if err := tx.AddVersion(v); err != nil {
			return err
		}
		module.Crashpoint("ctl.policy:before-commit")
		return nil
	}); err != nil {
		return nil, err
	}
	if dry {
		return api.PolicyRoleVersionResult{Role: name, Version: v.Version, Digest: policy.Digest(v.Rules), DryRun: true, Change: change}, nil
	}
	module.Crashpoint("ctl.policy:after")
	return api.PolicyRoleVersionResult{Role: name, Version: v.Version, Digest: v.Digest, Change: change}, nil
}

func (m *Module) roleEdit(c *module.Call) (any, error) {
	p := c.Params.(*api.PolicyRoleEditParams)
	rules, err := m.rules(c.Ctx, p.Rules)
	if err != nil {
		return nil, err
	}
	return m.publish(c, p.Name, p.ExpectVersion, p.DryRun, func(Repo) (policy.Version, error) {
		return policy.Version{Rules: rules, Source: policy.SourceEdit}, nil
	})
}

func (m *Module) roleReset(c *module.Call) (any, error) {
	p := c.Params.(*api.PolicyRoleResetParams)
	if p.Name != policy.RoleUser {
		return nil, fault.New(fault.Invalid, "only the built-in role user has a factory template")
	}
	return m.publish(c, p.Name, p.ExpectVersion, p.DryRun, func(Repo) (policy.Version, error) {
		return policy.Version{Rules: policy.UserFactory(), Source: policy.SourceReset}, nil
	})
}

func (m *Module) roleRollback(c *module.Call) (any, error) {
	p := c.Params.(*api.PolicyRoleRollbackParams)
	if p.To <= 0 || p.To == p.ExpectVersion {
		return nil, fault.New(fault.Invalid, "to: an earlier version than the one in effect")
	}
	return m.publish(c, p.Name, p.ExpectVersion, p.DryRun, func(tx Repo) (policy.Version, error) {
		old, err := tx.Version(p.Name, p.To)
		if err != nil {
			return policy.Version{}, err
		}
		return policy.Version{Rules: old.Rules, Source: policy.SourceRollback}, nil
	})
}

// roleDelete deletes a custom role and its versions; a role still
// assigned to an account is refused (take it away first).
func (m *Module) roleDelete(c *module.Call) (any, error) {
	p := c.Params.(*api.NameParams)
	if policy.BuiltinRole(p.Name) {
		return nil, fault.New(fault.Invalid, "%s is a built-in role", p.Name)
	}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		holders, err := tx.RoleHolders(p.Name)
		if err != nil {
			return err
		}
		if len(holders) > 0 {
			return fault.New(fault.Conflict, "role %s is assigned to %s: remove it from them first", p.Name, strings.Join(holders, ", "))
		}
		if err := tx.DeleteRole(p.Name); err != nil {
			return err
		}
		module.Crashpoint("ctl.policy:before-commit")
		return nil
	}); err != nil {
		return nil, err
	}
	module.Crashpoint("ctl.policy:after")
	return api.OpResult{Message: "role " + p.Name + " deleted"}, nil
}
