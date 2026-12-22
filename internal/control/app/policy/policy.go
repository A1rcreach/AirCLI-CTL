// Package policy owns the access policy: the roles and their immutable
// versions (access.show, access.role.show/history, access.role.create/
// edit/reset/rollback/delete). admin is locked; member starts at its managed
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
	port.EventRepo
}

// Module is the policy use-case module.
type Module struct {
	Env   module.Env
	Store port.UnitOfWork[Repo]
	// Classes are the policy classes of every operation (the host agent's,
	// asked over the link, and the control plane's own): a rule may name
	// public reads and service operations only.
	Classes Classes
	// Notifier tells the administrators that the managed template of
	// user changed (CheckTemplate) and ends that notification once it is
	// decided.
	Notifier Notifier
	// Events publishes access.template_changed.
	Events Events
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
		{Op: api.OpAccessShow, Class: policy.AdminOnly, Effect: r, Resource: sys, Handler: m.policyShow},
		{Op: api.OpAccessRoleShow, Class: policy.AdminOnly, Effect: r, Resource: sys, Handler: m.roleShow},
		{Op: api.OpAccessRoleHistory, Class: policy.AdminOnly, Effect: r, Resource: sys, Handler: m.roleHistory},
		{Op: api.OpAccessRoleCreate, Class: policy.AdminOnly, Effect: w, Confirm: api.ConfirmStandard, Resource: sys, Handler: m.roleCreate},
		{Op: api.OpAccessRoleEdit, Class: policy.AdminOnly, Effect: w, Confirm: api.ConfirmCritical, Resource: sys, Handler: m.roleEdit},
		{Op: api.OpAccessRoleReset, Class: policy.AdminOnly, Effect: w, Confirm: api.ConfirmCritical, Resource: sys, Handler: m.roleReset},
		{Op: api.OpAccessRoleRollback, Class: policy.AdminOnly, Effect: w, Confirm: api.ConfirmCritical, Resource: sys, Handler: m.roleRollback},
		{Op: api.OpAccessRoleDelete, Class: policy.AdminOnly, Effect: w, Confirm: api.ConfirmCritical, Resource: sys, Handler: m.roleDelete},
		{Op: api.OpAccessTemplateShow, Class: policy.AdminOnly, Effect: r, Resource: sys, Handler: m.templateShow},
		// ignoring a template changes nothing an account may do: standard
		{Op: api.OpAccessTemplateDismiss, Class: policy.AdminOnly, Effect: w, Confirm: api.ConfirmStandard, Resource: sys, Handler: m.templateDismiss},
		{Op: api.OpAccessGrantCreate, Class: policy.AdminOnly, Effect: w, Confirm: api.ConfirmCritical, Resource: sys, Handler: m.grantCreate},
		{Op: api.OpAccessGrantList, Class: policy.AdminOnly, Effect: r, Resource: sys, Handler: m.grantList},
		{Op: api.OpAccessGrantRevoke, Class: policy.AdminOnly, Effect: w, Confirm: api.ConfirmCritical, Resource: sys, Handler: m.grantRevoke},
	}
}

func roleAPI(r policy.Role) api.Role {
	return api.Role{Name: r.Name, Builtin: r.Builtin, Note: r.Note, Version: r.Current, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt}
}

func rulesAPI(rs []policy.Rule) []api.RoleRule {
	out := []api.RoleRule{}
	for _, r := range rs {
		out = append(out, api.RoleRule{Effect: r.Effect, Ops: r.Ops, Selector: api.Selector{Kind: r.Selector.Kind, Attrs: r.Selector.Attrs}})
	}
	return out
}

func versionAPI(v policy.Version) api.RoleVersion {
	return api.RoleVersion{Role: v.Role, Version: v.Version, Rules: rulesAPI(v.Rules), Digest: v.Digest, Source: v.Source,
		TemplateDigest: v.TemplateDigest, CreatedBy: v.CreatedBy, CreatedAt: v.CreatedAt}
}

func (m *Module) policyShow(c *module.Call) (any, error) {
	res := api.AccessResult{Roles: []api.Role{}}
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
	var res api.AccessRoleResult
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
	res := api.AccessRoleHistoryResult{Versions: []api.RoleVersion{}}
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
		return fault.User(fault.Invalid, "err.detail.access.note_one_line_most_200_characters", nil, "note: one line, at most 200 characters")
	}
	return nil
}

// rules validates and canonicalizes rules a caller wrote.
func (m *Module) rules(ctx context.Context, in []api.RoleRule) ([]policy.Rule, error) {
	rs := make([]policy.Rule, 0, len(in))
	for _, r := range in {
		for _, n := range r.Selector.Attrs["name"] {
			if err := validate.ServiceName(n); err != nil {
				return nil, err
			}
		}
		rs = append(rs, policy.Rule{Effect: r.Effect, Ops: r.Ops, Selector: policy.Selector{Kind: r.Selector.Kind, Attrs: r.Selector.Attrs}})
	}
	classes, err := m.Classes.Classes(ctx)
	if err != nil {
		return nil, err
	}
	if err := policy.CheckRules(classes, rs); err != nil {
		return nil, err
	}
	return policy.Canonical(rs), nil
}

func (m *Module) roleCreate(c *module.Call) (any, error) {
	p := c.Params.(*api.AccessRoleParams)
	if err := identity.ValidName(p.Name, "role"); err != nil {
		return nil, err
	}
	if policy.BuiltinRole(p.Name) {
		return nil, fault.User(fault.Invalid, "err.detail.access.is_a_built_in_role", map[string]string{"name": fmt.Sprint(p.Name)}, "%s is a built-in role", p.Name)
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
	return api.AccessRoleVersionResult{Role: p.Name, Version: 1, Digest: v.Digest, Change: m.Change(nil, rules, 0)}, nil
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
		return nil, fault.User(fault.Invalid, "err.detail.access.admin_locked_rules_change", nil, "admin is locked: it has no rules to change")
	}
	if expect <= 0 {
		return nil, fault.User(fault.Invalid, "err.detail.access.expect_version_version_effect_you_changing", nil, "expect_version: the version in effect you are changing is required")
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
			return fault.User(fault.Conflict, "err.detail.access.role_version_show_again_retry", map[string]string{"role": fmt.Sprint(name), "version": fmt.Sprint(r.Current), "value": fmt.Sprint(expect)}, "role %s is at version %d, not %d: show it again and retry", name, r.Current, expect)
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
		if name == policy.RoleMember {
			v.TemplateDigest = policy.Digest(policy.MemberTemplate())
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
		return api.AccessRoleVersionResult{Role: name, Version: v.Version, Digest: policy.Digest(v.Rules), DryRun: true, Change: change}, nil
	}
	module.Crashpoint("ctl.policy:after")
	return api.AccessRoleVersionResult{Role: name, Version: v.Version, Digest: v.Digest, Change: change}, nil
}

func (m *Module) roleEdit(c *module.Call) (any, error) {
	p := c.Params.(*api.AccessRoleEditParams)
	rules, err := m.rules(c.Ctx, p.Rules)
	if err != nil {
		return nil, err
	}
	return m.publish(c, p.Name, p.ExpectVersion, p.DryRun, func(Repo) (policy.Version, error) {
		return policy.Version{Rules: rules, Source: policy.SourceEdit}, nil
	})
}

func (m *Module) roleReset(c *module.Call) (any, error) {
	p := c.Params.(*api.AccessRoleResetParams)
	if p.Name != policy.RoleMember {
		return nil, fault.User(fault.Invalid, "err.detail.access.built_role_member_managed_template", nil, "only the built-in role member has a managed template")
	}
	var adopted bool
	res, err := m.publish(c, p.Name, p.ExpectVersion, p.DryRun, func(tx Repo) (policy.Version, error) {
		if !p.DryRun {
			var err error
			if adopted, err = m.adoptTx(tx, c.Caller.User); err != nil {
				return policy.Version{}, err
			}
		}
		return policy.Version{Rules: policy.MemberTemplate(), Source: policy.SourceReset}, nil
	})
	if err == nil && adopted {
		m.decided(c.Ctx, policy.Digest(policy.MemberTemplate()))
	}
	return res, err
}

func (m *Module) roleRollback(c *module.Call) (any, error) {
	p := c.Params.(*api.AccessRoleRollbackParams)
	if p.To <= 0 || p.To == p.ExpectVersion {
		return nil, fault.User(fault.Invalid, "err.detail.access.earlier_version_one_effect", nil, "to: an earlier version than the one in effect")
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
		return nil, fault.User(fault.Invalid, "err.detail.access.is_a_built_in_role", map[string]string{"name": fmt.Sprint(p.Name)}, "%s is a built-in role", p.Name)
	}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		holders, err := tx.RoleHolders(p.Name)
		if err != nil {
			return err
		}
		if len(holders) > 0 {
			return fault.User(fault.Conflict, "err.detail.access.role_assigned_remove_them_first", map[string]string{"role": fmt.Sprint(p.Name), "value": fmt.Sprint(strings.Join(holders, ", "))}, "role %s is assigned to %s: remove it from them first", p.Name, strings.Join(holders, ", "))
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
	return api.OpResult{Text: api.Result("result.policy.role_deleted", "name", p.Name)}, nil
}

func grantAPI(g policy.Grant) api.AccessGrant {
	return api.AccessGrant{ID: g.ID, Account: g.Account, Source: g.Source, Role: g.Role, Rules: rulesAPI(g.Rules),
		NotBefore: g.NotBefore, NotAfter: g.NotAfter, CreatedBy: g.CreatedBy, CreatedAt: g.CreatedAt}
}

func (m *Module) grantCreate(c *module.Call) (any, error) {
	p := c.Params.(*api.AccessGrantCreateParams)
	if p.Source != policy.GrantDirect && p.Source != policy.GrantTemporary {
		return nil, fault.User(fault.Invalid, "err.detail.access.source_direct_temporary_role_grants_written", nil, "source: direct or temporary (role grants are written by identity.account.role.add)")
	}
	if p.Source == policy.GrantTemporary && p.NotAfter <= 0 {
		return nil, fault.User(fault.Invalid, "err.detail.access.temporary_grant_end", nil, "not_after: a temporary grant must end")
	}
	if p.NotBefore > 0 && p.NotAfter > 0 && p.NotAfter <= p.NotBefore {
		return nil, fault.User(fault.Invalid, "err.detail.access.not_after_must_be_after_not", nil, "not_after must be after not_before")
	}
	rules, err := m.rules(c.Ctx, p.Rules)
	if err != nil {
		return nil, err
	}
	g := policy.Grant{ID: m.Env.IDs.New(), Account: p.Account, Source: p.Source, Rules: rules,
		NotBefore: p.NotBefore, NotAfter: p.NotAfter, CreatedBy: c.Caller.User, CreatedAt: m.Env.Now().Unix()}
	run := m.Store.Write
	if p.DryRun {
		run = m.Store.Read
	}
	if err := run(c.Ctx, func(tx Repo) error {
		if _, err := tx.Account(p.Account); err != nil {
			return err
		}
		if p.DryRun {
			return nil
		}
		if err := tx.PutAccessGrant(g); err != nil {
			return err
		}
		module.Crashpoint("ctl.policy:before-commit")
		return nil
	}); err != nil {
		return nil, err
	}
	if !p.DryRun {
		module.Crashpoint("ctl.policy:after")
	}
	return api.AccessGrantResult{Grant: grantAPI(g), DryRun: p.DryRun}, nil
}

func (m *Module) grantList(c *module.Call) (any, error) {
	p := c.Params.(*api.AccessGrantListParams)
	res := api.AccessGrantListResult{Grants: []api.AccessGrant{}}
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		gs, err := tx.ListGrants(p.Account)
		for _, g := range gs {
			if g.Source == policy.GrantRole {
				if vs, err := tx.Current([]string{g.Role}); err != nil {
					return err
				} else if len(vs) == 1 {
					g.Rules = vs[0].Rules
				}
			}
			res.Grants = append(res.Grants, grantAPI(g))
		}
		return err
	})
	return res, err
}

func (m *Module) grantRevoke(c *module.Call) (any, error) {
	p := c.Params.(*api.AccessGrantRevokeParams)
	var g policy.Grant
	run := m.Store.Write
	if p.DryRun {
		run = m.Store.Read
	}
	if err := run(c.Ctx, func(tx Repo) error {
		var err error
		if g, err = tx.AccessGrant(p.ID); err != nil {
			return err
		}
		if p.DryRun {
			return nil
		}
		if err := tx.DeleteAccessGrant(p.ID); err != nil {
			return err
		}
		module.Crashpoint("ctl.policy:before-commit")
		return nil
	}); err != nil {
		return nil, err
	}
	if !p.DryRun {
		module.Crashpoint("ctl.policy:after")
	}
	return api.AccessGrantResult{Grant: grantAPI(g), DryRun: p.DryRun}, nil
}
