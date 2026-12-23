// Package policy owns the access policy: roles, their immutable versions, and
// all access grants (role, direct, temporary). Every grant or role mutation
// enforces attenuation in the same database transaction via the injected
// GrantAuthorizer (backed by the sole PDP in control/app/authz).
package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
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
	OpMetas(ctx context.Context) (map[string]api.OpMeta, error)
}

// GrantAuthorizer enforces delegation attenuation inside a write transaction.
type GrantAuthorizer interface {
	AuthorizeGrantInTx(ctx context.Context, r Repo, caller module.Caller, rules []dpol.Rule, targetWindow dpol.Window, metas map[string]api.OpMeta) error
}

// RuleEngine provides canonicalization, validation, digesting, diffing, and
// built-in templates without coupling this module to any policy engine package.
type RuleEngine interface {
	CheckRules(metas map[string]api.OpMeta, rules []dpol.Rule, fields map[string][]string) error
	CanonicalRules(rules []dpol.Rule) []dpol.Rule
	RuleDigest(rules []dpol.Rule) string
	DiffRules(have, want []dpol.Rule) (added, removed []dpol.Rule)
	MemberTemplate() []dpol.Rule
	AdminTemplate(metas map[string]api.OpMeta) []dpol.Rule
}

// Module is the policy use-case module.
type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Metas    OpMetas
	Authz    GrantAuthorizer
	Engine   RuleEngine
	Fields   func() map[string][]string
	Notifier Notifier
	Events   Events
}

// diffOps is what replacing the rules have with want adds and drops.
func diffOps(have, want []dpol.Rule) (added, dropped []string) {
	ops := func(rs []dpol.Rule) map[string]bool {
		set := map[string]bool{}
		for _, r := range rs {
			for _, o := range r.Actions {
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
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	explicit := api.OpMeta{Mode: api.ModeAuthorized, ExplicitOnly: true}
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpAccessShow, Meta: auth, Effect: r, Resource: sys}, m.policyShow),
		module.Typed(module.OpDef{Op: api.OpAccessRoleShow, Meta: auth, Effect: r, Resource: sys}, m.roleShow),
		module.Typed(module.OpDef{Op: api.OpAccessRoleHistory, Meta: auth, Effect: r, Resource: sys}, m.roleHistory),
		module.Typed(module.OpDef{Op: api.OpAccessRoleCreate, Meta: explicit, Effect: w, Confirm: api.ConfirmStandard, Resource: sys}, m.roleCreate),
		module.Typed(module.OpDef{Op: api.OpAccessRoleEdit, Meta: explicit, Effect: w, Confirm: api.ConfirmCritical, Resource: sys}, m.roleEdit),
		module.Typed(module.OpDef{Op: api.OpAccessRoleReset, Meta: explicit, Effect: w, Confirm: api.ConfirmCritical, Resource: sys}, m.roleReset),
		module.Typed(module.OpDef{Op: api.OpAccessRoleRollback, Meta: explicit, Effect: w, Confirm: api.ConfirmCritical, Resource: sys}, m.roleRollback),
		module.Typed(module.OpDef{Op: api.OpAccessRoleDelete, Meta: explicit, Effect: w, Confirm: api.ConfirmCritical, Resource: sys}, m.roleDelete),
		module.Typed(module.OpDef{Op: api.OpAccessTemplateShow, Meta: auth, Effect: r, Resource: sys}, m.templateShow),
		module.Typed(module.OpDef{Op: api.OpAccessTemplateDismiss, Meta: auth, Effect: w, Confirm: api.ConfirmStandard, Resource: sys}, m.templateDismiss),
		module.Typed(module.OpDef{Op: api.OpAccessGrantCreate, Meta: explicit, Effect: w, Confirm: api.ConfirmCritical, Resource: sys}, m.grantCreate),
		module.Typed(module.OpDef{Op: api.OpAccessGrantList, Meta: auth, Effect: r, Resource: sys}, m.grantList),
		module.Typed(module.OpDef{Op: api.OpAccessGrantRevoke, Meta: explicit, Effect: w, Confirm: api.ConfirmCritical, Resource: sys}, m.grantRevoke),
	}
}

func roleAPI(r port.Role) api.Role {
	return api.Role{Name: r.Name, Builtin: r.Builtin, Note: r.Note, Version: r.Current, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt}
}

func fieldsToAPI(f dpol.FieldSet) api.FieldSet {
	if f.All {
		return api.AllFields()
	}
	if len(f.List) == 0 {
		return api.NoFields()
	}
	return api.FieldSet{List: slices.Clone(f.List)}
}

func fieldsFromAPI(f api.FieldSet) dpol.FieldSet {
	if f.All {
		return dpol.AllFields()
	}
	if len(f.List) == 0 {
		return dpol.NoFields()
	}
	return dpol.SomeFields(f.List...)
}

func rulesAPI(rs []dpol.Rule) []api.RoleRule {
	out := []api.RoleRule{}
	for _, r := range rs {
		rr := api.RoleRule{Effect: string(r.Effect), Ops: slices.Clone(r.Actions), Fields: fieldsToAPI(r.Fields)}
		for _, c := range r.When {
			rr.When = append(rr.When, condAPI(c))
		}
		out = append(out, rr)
	}
	return out
}

func versionAPI(v port.RoleVersion) api.RoleVersion {
	return api.RoleVersion{Role: v.Role, Version: v.Version, Rules: rulesAPI(v.Rules), Digest: v.Digest, Source: v.Source,
		TemplateDigest: v.TemplateDigest, CreatedBy: v.CreatedBy, CreatedAt: v.CreatedAt}
}

func (m *Module) rules(metas map[string]api.OpMeta, in []api.RoleRule) ([]dpol.Rule, error) {
	if m.Engine == nil {
		return nil, fault.User(fault.Internal, "err.detail.access.authorization_metadata_unavailable", nil, "rule engine not wired")
	}
	rs := make([]dpol.Rule, 0, len(in))
	for _, r := range in {
		rs = append(rs, ruleFromAPI(r))
	}
	var fields map[string][]string
	if m.Fields != nil {
		fields = m.Fields()
	}
	if err := m.Engine.CheckRules(metas, rs, fields); err != nil {
		return nil, err
	}
	return m.Engine.CanonicalRules(rs), nil
}

func exprFromAPI(e api.Expr) dpol.Expr {
	out := dpol.Expr{Ref: e.Ref}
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

func exprAPI(e dpol.Expr) api.Expr {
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

func cmpFromAPI(c *api.Cmp) *dpol.Cmp {
	if c == nil {
		return nil
	}
	return &dpol.Cmp{Left: exprFromAPI(c.Left), Right: exprFromAPI(c.Right)}
}

func cmpAPI(c *dpol.Cmp) *api.Cmp {
	if c == nil {
		return nil
	}
	return &api.Cmp{Left: exprAPI(c.Left), Right: exprAPI(c.Right)}
}

func inFromAPI(c *api.InCmp) *dpol.InCmp {
	if c == nil {
		return nil
	}
	return &dpol.InCmp{Left: exprFromAPI(c.Left), Right: slices.Clone(c.Right)}
}

func inAPI(c *dpol.InCmp) *api.InCmp {
	if c == nil {
		return nil
	}
	return &api.InCmp{Left: exprAPI(c.Left), Right: slices.Clone(c.Right)}
}

func ruleFromAPI(r api.RoleRule) dpol.Rule {
	out := dpol.Rule{Effect: dpol.Effect(r.Effect), Actions: slices.Clone(r.Ops), Fields: fieldsFromAPI(r.Fields)}
	for _, c := range r.When {
		out.When = append(out.When, condFromAPI(c))
	}
	return out
}

func condFromAPI(c api.Cond) dpol.Cond {
	out := dpol.Cond{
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

func condAPI(c dpol.Cond) api.Cond {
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

func (m *Module) authorizeTx(c *module.Call, tx Repo, rules []dpol.Rule, w dpol.Window, metas map[string]api.OpMeta) error {
	if m.Authz == nil {
		return fault.User(fault.Internal, "err.detail.access.grant_authorizer_not_wired", nil, "grant authorizer not wired")
	}
	return m.Authz.AuthorizeGrantInTx(c.Ctx, tx, c.Caller, rules, w, metas)
}

func (m *Module) opMetas(ctx context.Context) (map[string]api.OpMeta, error) {
	if m.Metas == nil {
		return nil, fault.User(fault.Internal, "err.detail.access.authorization_metadata_unavailable", nil, "authorization metadata unavailable")
	}
	return m.Metas.OpMetas(ctx)
}

func (m *Module) policyShow(c module.TypedCall[api.Empty]) (any, error) {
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

func (m *Module) roleShow(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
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

func (m *Module) roleHistory(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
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

func (m *Module) roleCreate(c module.TypedCall[api.AccessRoleParams]) (any, error) {
	p := c.Params
	if err := identity.ValidName(p.Name, "role"); err != nil {
		return nil, err
	}
	if port.BuiltinRole(p.Name) {
		return nil, fault.User(fault.Invalid, "err.detail.access.is_a_built_in_role", map[string]string{"name": fmt.Sprint(p.Name)}, "%s is a built-in role", p.Name)
	}
	if err := identity.ValidNote(p.Note); err != nil {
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
	v := port.RoleVersion{Role: p.Name, Version: 1, Rules: rules, Digest: m.Engine.RuleDigest(rules), Source: port.SourceEdit, CreatedBy: c.Caller.User, CreatedAt: now}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		if err := m.authorizeTx(c.Call, tx, rules, dpol.Window{}, metas); err != nil {
			return err
		}
		if err := tx.CreateRole(port.Role{Name: p.Name, Note: p.Note, CreatedBy: c.Caller.User, CreatedAt: now}, v); err != nil {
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
func (m *Module) Change(have, want []dpol.Rule, accounts int64) api.RoleChange {
	if m.Engine == nil {
		return api.RoleChange{Added: []api.RoleRule{}, Removed: []api.RoleRule{}, Accounts: accounts}
	}
	added, removed := m.Engine.DiffRules(have, want)
	return api.RoleChange{Added: rulesAPI(added), Removed: rulesAPI(removed), Accounts: accounts}
}

// publishWithMetas appends the next version of a role in one transaction,
// enforcing version CAS and in-transaction delegation attenuation atomically.
func (m *Module) publishWithMetas(c *module.Call, name string, expect int64, dry bool, metas map[string]api.OpMeta, next func(tx Repo) (port.RoleVersion, error)) (any, error) {
	if name == port.RoleAdmin {
		return nil, fault.User(fault.Invalid, "err.detail.access.admin_locked_rules_change", nil, "admin is locked: it has no rules to change")
	}
	if expect <= 0 {
		return nil, fault.User(fault.Invalid, "err.detail.access.expect_version_version_effect_you_changing", nil, "expect_version: the version in effect you are changing is required")
	}
	var v port.RoleVersion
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
		if err := m.authorizeTx(c, tx, v.Rules, dpol.Window{}, metas); err != nil {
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
		v.Role, v.Version, v.Digest, v.CreatedBy, v.CreatedAt = name, r.Current+1, m.Engine.RuleDigest(v.Rules), c.Caller.User, m.Env.Now().Unix()
		if name == port.RoleMember {
			v.TemplateDigest = m.Engine.RuleDigest(m.Engine.MemberTemplate())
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
		return api.AccessRoleVersionResult{Role: name, Version: v.Version, Digest: m.Engine.RuleDigest(v.Rules), DryRun: true, Change: change}, nil
	}
	module.Crashpoint("ctl.policy:after")
	return api.AccessRoleVersionResult{Role: name, Version: v.Version, Digest: v.Digest, Change: change}, nil
}

func (m *Module) publish(c *module.Call, name string, expect int64, dry bool, next func(tx Repo) (port.RoleVersion, error)) (any, error) {
	return m.publishWithMetas(c, name, expect, dry, nil, next)
}

func (m *Module) roleEdit(c module.TypedCall[api.AccessRoleEditParams]) (any, error) {
	p := c.Params
	metas, err := m.opMetas(c.Ctx)
	if err != nil {
		return nil, err
	}
	rules, err := m.rules(metas, p.Rules)
	if err != nil {
		return nil, err
	}
	return m.publishWithMetas(c.Call, p.Name, p.ExpectVersion, p.DryRun, metas, func(Repo) (port.RoleVersion, error) {
		return port.RoleVersion{Rules: rules, Source: port.SourceEdit}, nil
	})
}

func (m *Module) roleReset(c module.TypedCall[api.AccessRoleResetParams]) (any, error) {
	p := c.Params
	if p.Name != port.RoleMember {
		return nil, fault.User(fault.Invalid, "err.detail.access.built_role_member_managed_template", nil, "only the built-in role member has a managed template")
	}
	var adopted bool
	tpl := m.Engine.MemberTemplate()
	res, err := m.publish(c.Call, p.Name, p.ExpectVersion, p.DryRun, func(tx Repo) (port.RoleVersion, error) {
		if !p.DryRun {
			var err error
			if adopted, err = m.adoptTx(tx, c.Caller.User); err != nil {
				return port.RoleVersion{}, err
			}
		}
		return port.RoleVersion{Rules: tpl, Source: port.SourceReset}, nil
	})
	if err == nil && adopted {
		m.decided(c.Ctx, m.Engine.RuleDigest(tpl))
	}
	return res, err
}

func (m *Module) roleRollback(c module.TypedCall[api.AccessRoleRollbackParams]) (any, error) {
	p := c.Params
	if p.To <= 0 || p.To == p.ExpectVersion {
		return nil, fault.User(fault.Invalid, "err.detail.access.earlier_version_one_effect", nil, "to: an earlier version than the one in effect")
	}
	return m.publish(c.Call, p.Name, p.ExpectVersion, p.DryRun, func(tx Repo) (port.RoleVersion, error) {
		v, err := tx.Version(p.Name, p.To)
		if err != nil {
			return port.RoleVersion{}, err
		}
		return port.RoleVersion{Rules: v.Rules, Source: port.SourceRollback}, nil
	})
}

func (m *Module) roleDelete(c module.TypedCall[api.NameParams]) (any, error) {
	p := c.Params
	if port.BuiltinRole(p.Name) {
		return nil, fault.User(fault.Invalid, "err.detail.access.is_a_built_in_role", map[string]string{"name": fmt.Sprint(p.Name)}, "%s is a built-in role", p.Name)
	}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		holders, err := tx.RoleHolders(p.Name)
		if err != nil {
			return err
		}
		if len(holders) > 0 {
			return fault.User(fault.Conflict, "err.detail.access.role_s_is_assigned_to_s_revoke_its", map[string]string{"role": fmt.Sprint(p.Name), "value": fmt.Sprint(strings.Join(holders, ", "))}, "role %s is assigned to %s: revoke its grants first", p.Name, strings.Join(holders, ", "))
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

func grantAPI(g port.AccessGrant) api.AccessGrant {
	return api.AccessGrant{ID: g.ID, Account: g.Account, Source: g.Source, Role: g.Role, Rules: rulesAPI(g.Rules),
		NotBefore: g.NotBefore, NotAfter: g.NotAfter, CreatedBy: g.CreatedBy, CreatedAt: g.CreatedAt}
}

func (m *Module) grantRules(tx Repo, g port.AccessGrant, metas map[string]api.OpMeta) ([]dpol.Rule, error) {
	if g.Source != port.GrantRole {
		return g.Rules, nil
	}
	if g.Role == port.RoleAdmin {
		return m.Engine.AdminTemplate(metas), nil
	}
	role, err := tx.Role(g.Role)
	if err != nil {
		return nil, err
	}
	v, err := tx.Version(g.Role, role.Current)
	if err != nil {
		return nil, err
	}
	return v.Rules, nil
}

func (m *Module) grantCreate(c module.TypedCall[api.AccessGrantCreateParams]) (any, error) {
	p := c.Params
	switch p.Source {
	case port.GrantRole, port.GrantDirect, port.GrantTemporary:
	default:
		return nil, fault.User(fault.Invalid, "err.detail.access.source_must_be_role_direct_or_temporary", nil, "source must be role, direct, or temporary")
	}
	if p.Source == port.GrantTemporary && p.NotAfter <= 0 {
		return nil, fault.User(fault.Invalid, "err.detail.access.temporary_grant_end", nil, "not_after: a temporary grant must end")
	}
	if p.NotBefore > 0 && p.NotAfter > 0 && p.NotAfter <= p.NotBefore {
		return nil, fault.User(fault.Invalid, "err.detail.access.not_after_must_be_after_not", nil, "not_after must be after not_before")
	}
	metas, err := m.opMetas(c.Ctx)
	if err != nil {
		return nil, err
	}
	var rules []dpol.Rule
	if p.Source == port.GrantRole {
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

	window := dpol.Window{NotBefore: p.NotBefore, NotAfter: p.NotAfter}
	g := port.AccessGrant{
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
		targetRules, err := m.grantRules(tx, g, metas)
		if err != nil {
			return err
		}
		if err := m.authorizeTx(c.Call, tx, targetRules, window, metas); err != nil {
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

func (m *Module) grantList(c module.TypedCall[api.AccessGrantListParams]) (any, error) {
	p := c.Params
	metas, err := m.opMetas(c.Ctx)
	if err != nil {
		return nil, err
	}
	res := api.AccessGrantListResult{Grants: []api.AccessGrant{}}
	err = m.Store.Read(c.Ctx, func(tx Repo) error {
		gs, err := tx.ListGrants(p.Account)
		if err != nil {
			return err
		}
		var roleNames []string
		for _, g := range gs {
			if g.Source == port.GrantRole && g.Role != "" && g.Role != port.RoleAdmin && !slices.Contains(roleNames, g.Role) {
				roleNames = append(roleNames, g.Role)
			}
		}
		versions := map[string][]dpol.Rule{}
		if len(roleNames) > 0 {
			vs, err := tx.Current(roleNames)
			if err != nil {
				return err
			}
			for _, v := range vs {
				versions[v.Role] = v.Rules
			}
		}
		var adminRules []dpol.Rule
		for _, g := range gs {
			if g.Source == port.GrantRole {
				if g.Role == port.RoleAdmin {
					if adminRules == nil && m.Engine != nil {
						adminRules = m.Engine.AdminTemplate(metas)
					}
					g.Rules = adminRules
				} else if rs, ok := versions[g.Role]; ok {
					g.Rules = rs
				}
			}
			res.Grants = append(res.Grants, grantAPI(g))
		}
		return nil
	})
	return res, err
}

func (m *Module) grantRevoke(c module.TypedCall[api.AccessGrantRevokeParams]) (any, error) {
	p := c.Params
	metas, err := m.opMetas(c.Ctx)
	if err != nil {
		return nil, err
	}
	var g port.AccessGrant
	run := m.Store.Write
	if p.DryRun {
		run = m.Store.Read
	}
	if err := run(c.Ctx, func(tx Repo) error {
		var err error
		if g, err = tx.AccessGrant(p.ID); err != nil {
			return err
		}
		targetRules, err := m.grantRules(tx, g, metas)
		if err != nil && fault.KindOf(err) != fault.NotFound {
			return err
		}
		if err := m.authorizeTx(c.Call, tx, targetRules, g.Window(), metas); err != nil {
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
