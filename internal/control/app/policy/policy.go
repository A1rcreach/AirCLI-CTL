// Package policy owns the access policy: roles, their immutable versions, and
// all access grants (role, direct, temporary). Every grant or role mutation
// enforces attenuation in the same database transaction via the sole PDP
// (control/app/authz.AuthorizeGrantInTx).
package policy

import (
	"fmt"
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Repo is the policy module's persistence view: full PolicyRepo + EventRepo
// plus read-only identity facts required by in-transaction attenuation checks.
type Repo interface {
	port.PolicyRepo
	port.EventRepo
	Account(user string) (port.Account, error)
	GroupsOf(account string) ([]string, error)
	AttrsOf(account string) (map[string]string, error)
}

// OpMetas provides the orthogonal authorization metadata of every operation.
type OpMetas interface {
	OpMetas(ctx context.Context) (map[string]policy.OpMeta, error)
}

// GrantAuthorizer enforces delegation attenuation inside a write transaction.
type GrantAuthorizer interface {
	AuthorizeGrantInTx(ctx context.Context, r authz.Repo, caller module.Caller, rules []policy.Rule, targetWindow policy.Window, metas map[string]policy.OpMeta) error
}

// Module is the policy use-case module.
type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Metas    OpMetas
	Authz    GrantAuthorizer
	Fields   func() map[string][]string
	Notifier Notifier
	Events   Events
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

// Members lists the enabled accounts currently holding a role grant.
func (m *Module) Members(ctx context.Context, role string) ([]string, error) {
	var out []string
	err := m.Store.Read(ctx, func(tx Repo) error {
		users, err := tx.RoleHolders(role)
		if err != nil {
			return err
		}
		for _, u := range users {
			a, err := tx.Account(u)
			if errors.Is(err, fault.NotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if !a.Disabled {
				out = append(out, u)
			}
		}
		return nil
	})
	return out, err
}

// Assignments maps every account name to its held role names (read-only view
// for identity.account.list).
func (m *Module) Assignments(ctx context.Context) (map[string][]string, error) {
	var out map[string][]string
	err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		out, err = tx.Assignments()
		return err
	})
	return out, err
}

// SweepExpired prunes time-bounded grants whose not_after has elapsed.
// Each deletion fires the SQLite trigger that advances authz_revision.
func (m *Module) SweepExpired(ctx context.Context) (int64, error) {
	now := m.Env.Now().Unix()
	var n int64
	err := m.Store.Write(ctx, func(tx Repo) error {
		var err error
		n, err = tx.DeleteExpiredGrants(now)
		return err
	})
	return n, err
}

// Name is the module name.
func (m *Module) Name() string { return "policy" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	sys, w, r := module.SystemResource, module.Write, module.Read
	auth := policy.OpMeta{Mode: policy.ModeAuthorized}
	explicit := policy.OpMeta{Mode: policy.ModeAuthorized, ExplicitOnly: true}
	return []module.OpDef{
		{Op: api.OpAccessShow, Meta: auth, Effect: r, Resource: sys, Handler: m.policyShow},
		{Op: api.OpAccessRoleShow, Meta: auth, Effect: r, Resource: sys, Handler: m.roleShow},
		{Op: api.OpAccessRoleHistory, Meta: auth, Effect: r, Resource: sys, Handler: m.roleHistory},
		{Op: api.OpAccessRoleCreate, Meta: explicit, Effect: w, Confirm: api.ConfirmStandard, Resource: sys, Handler: m.roleCreate},
		{Op: api.OpAccessRoleEdit, Meta: explicit, Effect: w, Confirm: api.ConfirmCritical, Resource: sys, Handler: m.roleEdit},
		{Op: api.OpAccessRoleReset, Meta: explicit, Effect: w, Confirm: api.ConfirmCritical, Resource: sys, Handler: m.roleReset},
		{Op: api.OpAccessRoleRollback, Meta: explicit, Effect: w, Confirm: api.ConfirmCritical, Resource: sys, Handler: m.roleRollback},
		{Op: api.OpAccessRoleDelete, Meta: explicit, Effect: w, Confirm: api.ConfirmCritical, Resource: sys, Handler: m.roleDelete},
		{Op: api.OpAccessTemplateShow, Meta: auth, Effect: r, Resource: sys, Handler: m.templateShow},
		{Op: api.OpAccessTemplateDismiss, Meta: auth, Effect: w, Confirm: api.ConfirmStandard, Resource: sys, Handler: m.templateDismiss},
		{Op: api.OpAccessGrantCreate, Meta: explicit, Effect: w, Confirm: api.ConfirmCritical, Resource: sys, Handler: m.grantCreate},
		{Op: api.OpAccessGrantList, Meta: auth, Effect: r, Resource: sys, Handler: m.grantList},
		{Op: api.OpAccessGrantRevoke, Meta: explicit, Effect: w, Confirm: api.ConfirmCritical, Resource: sys, Handler: m.grantRevoke},
	}
}

func roleAPI(r policy.Role) api.Role {
	return api.Role{Name: r.Name, Builtin: r.Builtin, Note: r.Note, Version: r.Current, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt}
}

func rulesAPI(rs []policy.Rule) []api.RoleRule {
	out := []api.RoleRule{}
	for _, r := range rs {
		rr := api.RoleRule{Effect: r.Effect, Ops: r.Ops, Fields: r.Fields}
		for _, c := range r.When {
			rr.When = append(rr.When, condAPI(c))
		}
		out = append(out, rr)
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

// rules validates and canonicalizes rules written by a caller using the
// caller-prefetched authorization metadata snapshot.
func (m *Module) rules(metas map[string]policy.OpMeta, in []api.RoleRule) ([]policy.Rule, error) {
	rs := make([]policy.Rule, 0, len(in))
	for _, r := range in {
		rs = append(rs, ruleFromAPI(r))
	}
	var fields map[string][]string
	if m.Fields != nil {
		fields = m.Fields()
	}
	if err := policy.CheckRules(metas, rs, fields); err != nil {
		return nil, err
	}
	return policy.Canonical(rs), nil
}

func exprFromAPI(e api.Expr) policy.Expr {
	out := policy.Expr{Ref: e.Ref}
	if e.Str != nil {
		v := *e.Str
		out.Str = &v
	}
	if e.Int != nil {
		v := *e.Int
		out.Int = &v
	}
	if e.Bool != nil {
		v := *e.Bool
		out.Bool = &v
	}
	return out
}

func exprAPI(e policy.Expr) api.Expr {
	out := api.Expr{Ref: e.Ref}
	if e.Str != nil {
		v := *e.Str
		out.Str = &v
	}
	if e.Int != nil {
		v := *e.Int
		out.Int = &v
	}
	if e.Bool != nil {
		v := *e.Bool
		out.Bool = &v
	}
	return out
}

func cmpFromAPI(c *api.Cmp) *policy.Cmp {
	if c == nil {
		return nil
	}
	return &policy.Cmp{Left: exprFromAPI(c.Left), Right: exprFromAPI(c.Right)}
}

func cmpAPI(c *policy.Cmp) *api.Cmp {
	if c == nil {
		return nil
	}
	return &api.Cmp{Left: exprAPI(c.Left), Right: exprAPI(c.Right)}
}

func inFromAPI(c *api.InCmp) *policy.InCmp {
	if c == nil {
		return nil
	}
	return &policy.InCmp{Left: exprFromAPI(c.Left), Right: slices.Clone(c.Right)}
}

func inAPI(c *policy.InCmp) *api.InCmp {
	if c == nil {
		return nil
	}
	return &api.InCmp{Left: exprAPI(c.Left), Right: slices.Clone(c.Right)}
}

func ruleFromAPI(r api.RoleRule) policy.Rule {
	out := policy.Rule{Effect: r.Effect, Ops: slices.Clone(r.Ops), Fields: slices.Clone(r.Fields)}
	for _, c := range r.When {
		out.When = append(out.When, condFromAPI(c))
	}
	return out
}

func condFromAPI(c api.Cond) policy.Cond {
	out := policy.Cond{
		Exists:     c.Exists,
		Eq:         cmpFromAPI(c.Eq),
		Ne:         cmpFromAPI(c.Ne),
		Prefix:     cmpFromAPI(c.Prefix),
		In:         inFromAPI(c.In),
		Lt:         cmpFromAPI(c.Lt),
		Gt:         cmpFromAPI(c.Gt),
		Le:         cmpFromAPI(c.Le),
		Ge:         cmpFromAPI(c.Ge),
		Contains:   cmpFromAPI(c.Contains),
		Intersects: inFromAPI(c.Intersects),
	}
	for _, x := range c.All {
		out.All = append(out.All, condFromAPI(x))
	}
	for _, x := range c.Any {
		out.Any = append(out.Any, condFromAPI(x))
	}
	if c.Not != nil {
		n := condFromAPI(*c.Not)
		out.Not = &n
	}
	return out
}

func condAPI(c policy.Cond) api.Cond {
	out := api.Cond{
		Exists:     c.Exists,
		Eq:         cmpAPI(c.Eq),
		Ne:         cmpAPI(c.Ne),
		Prefix:     cmpAPI(c.Prefix),
		In:         inAPI(c.In),
		Lt:         cmpAPI(c.Lt),
		Gt:         cmpAPI(c.Gt),
		Le:         cmpAPI(c.Le),
		Ge:         cmpAPI(c.Ge),
		Contains:   cmpAPI(c.Contains),
		Intersects: inAPI(c.Intersects),
	}
	for _, x := range c.All {
		out.All = append(out.All, condAPI(x))
	}
	for _, x := range c.Any {
		out.Any = append(out.Any, condAPI(x))
	}
	if c.Not != nil {
		n := condAPI(*c.Not)
		out.Not = &n
	}
	return out
}

func (m *Module) authorizeTx(c *module.Call, tx Repo, rules []policy.Rule, w policy.Window, metas map[string]policy.OpMeta) error {
	if m.Authz == nil {
		return fault.User(fault.Internal, "err.detail.access.grant_authorizer_not_wired", nil, "grant authorizer not wired")
	}
	return m.Authz.AuthorizeGrantInTx(c.Ctx, tx, c.Caller, rules, w, metas)
}

func (m *Module) opMetas(ctx context.Context) (map[string]policy.OpMeta, error) {
	if m.Metas == nil {
		return nil, fault.User(fault.Internal, "err.detail.access.authorization_metadata_unavailable", nil, "authorization metadata unavailable")
	}
	return m.Metas.OpMetas(ctx)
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
	metas, err := m.opMetas(c.Ctx)
	if err != nil {
		return nil, err
	}
	rules, err := m.rules(metas, p.Rules)
	if err != nil {
		return nil, err
	}
	now := m.Env.Now().Unix()
	v := policy.Version{Role: p.Name, Version: 1, Rules: rules, Digest: policy.Digest(rules), Source: policy.SourceEdit, CreatedBy: c.Caller.User, CreatedAt: now}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		if err := m.authorizeTx(c, tx, rules, policy.Window{}, metas); err != nil {
			return err
		}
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

// publish appends the next version of a role in one transaction, enforcing
// version CAS and in-transaction delegation attenuation atomically.
func (m *Module) publishWithMetas(c *module.Call, name string, expect int64, dry bool, metas map[string]policy.OpMeta, next func(tx Repo) (policy.Version, error)) (any, error) {
	if name == policy.RoleAdmin {
		return nil, fault.User(fault.Invalid, "err.detail.access.admin_locked_rules_change", nil, "admin is locked: it has no rules to change")
	}
	if expect <= 0 {
		return nil, fault.User(fault.Invalid, "err.detail.access.expect_version_version_effect_you_changing", nil, "expect_version: the version in effect you are changing is required")
	}
	var v policy.Version
	var change api.RoleChange
	if metas == nil {
		var err error
		metas, err = m.opMetas(c.Ctx)
		if err != nil {
			return nil, err
		}
	}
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
		if err := m.authorizeTx(c, tx, v.Rules, policy.Window{}, metas); err != nil {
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

func (m *Module) publish(c *module.Call, name string, expect int64, dry bool, next func(tx Repo) (policy.Version, error)) (any, error) {
	return m.publishWithMetas(c, name, expect, dry, nil, next)
}

func (m *Module) roleEdit(c *module.Call) (any, error) {
	p := c.Params.(*api.AccessRoleEditParams)
	metas, err := m.opMetas(c.Ctx)
	if err != nil {
		return nil, err
	}
	rules, err := m.rules(metas, p.Rules)
	if err != nil {
		return nil, err
	}
	return m.publishWithMetas(c, p.Name, p.ExpectVersion, p.DryRun, metas, func(Repo) (policy.Version, error) {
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
		v, err := tx.Version(p.Name, p.To)
		if err != nil {
			return policy.Version{}, err
		}
		return policy.Version{Rules: v.Rules, Source: policy.SourceRollback}, nil
	})
}

// roleDelete deletes a custom role and its versions; a role still
// assigned to an account is refused (revoke its grants first).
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
			return fault.User(fault.Conflict, "err.detail.access.role_s_is_assigned_to_s_revoke_its", map[string]string{"value": fmt.Sprint(p.Name), "value2": fmt.Sprint(strings.Join(holders, ", "))}, "role %s is assigned to %s: revoke its grants first", p.Name, strings.Join(holders, ", "))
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
	switch p.Source {
	case policy.GrantRole, policy.GrantDirect, policy.GrantTemporary:
	default:
		return nil, fault.User(fault.Invalid, "err.detail.access.source_must_be_role_direct_or_temporary", nil, "source must be role, direct, or temporary")
	}
	if p.Source == policy.GrantTemporary && p.NotAfter <= 0 {
		return nil, fault.User(fault.Invalid, "err.detail.access.temporary_grant_end", nil, "not_after: a temporary grant must end")
	}
	if p.NotBefore > 0 && p.NotAfter > 0 && p.NotAfter <= p.NotBefore {
		return nil, fault.User(fault.Invalid, "err.detail.access.not_after_must_be_after_not", nil, "not_after must be after not_before")
	}
	metas, err := m.opMetas(c.Ctx)
	if err != nil {
		return nil, err
	}
	var rules []policy.Rule
	if p.Source == policy.GrantRole {
		if p.Role == "" {
			return nil, fault.User(fault.Invalid, "err.detail.access.role_is_required_for_a_role_grant", nil, "role is required for a role grant")
		}
		if len(p.Rules) > 0 {
			return nil, fault.User(fault.Invalid, "err.detail.access.role_grant_cannot_also_specify_inline_rules", nil, "role grant cannot also specify inline rules")
		}
	} else {
		if p.Role != "" {
			return nil, fault.User(fault.Invalid, "err.detail.access.role_is_only_valid_when_source_is_role", nil, "role is only valid when source is role")
		}
		rules, err = m.rules(metas, p.Rules)
		if err != nil {
			return nil, err
		}
	}

	window := policy.Window{NotBefore: p.NotBefore, NotAfter: p.NotAfter}
	g := policy.Grant{
		ID:        m.Env.IDs.New(),
		Account:   p.Account,
		Source:    p.Source,
		Role:      p.Role,
		Rules:     rules,
		NotBefore: p.NotBefore,
		NotAfter:  p.NotAfter,
		CreatedBy: c.Caller.User,
		CreatedAt: m.Env.Now().Unix(),
	}
	run := m.Store.Write
	if p.DryRun {
		run = m.Store.Read
	}
	if err := run(c.Ctx, func(tx Repo) error {
		if _, err := tx.Account(p.Account); err != nil {
			if errors.Is(err, fault.NotFound) {
				return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "account", "name": fmt.Sprint(p.Account)}, "account %s does not exist", p.Account)
			}
			return err
		}
		targetRules := rules
		if p.Source == policy.GrantRole {
			if p.Role == policy.RoleAdmin {
				targetRules = policy.AdminTemplate(metas)
			} else {
				role, err := tx.Role(p.Role)
				if err != nil {
					return err
				}
				v, err := tx.Version(p.Role, role.Current)
				if err != nil {
					return err
				}
				targetRules = v.Rules
			}
		}
		if err := m.authorizeTx(c, tx, targetRules, window, metas); err != nil {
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
	metas, err := m.Metas.OpMetas(c.Ctx)
	if err != nil {
		return nil, err
	}
	res := api.AccessGrantListResult{Grants: []api.AccessGrant{}}
	err = m.Store.Read(c.Ctx, func(tx Repo) error {
		gs, err := tx.ListGrants(p.Account)
		for _, g := range gs {
			if g.Source == policy.GrantRole {
				if g.Role == policy.RoleAdmin {
					g.Rules = policy.AdminTemplate(metas)
				} else if vs, err := tx.Current([]string{g.Role}); err != nil {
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
