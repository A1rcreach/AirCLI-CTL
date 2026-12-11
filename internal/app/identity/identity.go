// Package identity resolves kernel credentials into subjects and owns the
// admin lists and group grants (whoami, policy.show, policy.set_admin_*,
// policy.grant, policy.revoke). It never decides roles: policy does.
package identity

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Module is the identity use-case module.
type Module struct {
	Env      module.Env
	Store    port.Store
	Accounts port.Accounts
	Journal  *journal.Journal
	// Delegable reports whether an op may be named by a group grant
	// (wired to the policy table by app/core).
	// Unread counts a subject's unread notifications (wired by app/core
	// to app/notify; nil = not shown).
	Unread    func(ctx context.Context, s access.Subject, admin bool) int64
	Delegable func(op string) bool
}

// Resolve maps uid/gid/pid to a subject using the account database.
// Unknown uids are rejected.
func (m *Module) Resolve(_ context.Context, uid, gid uint32, pid int32) (access.Subject, error) {
	s := access.Subject{UID: uid, GID: gid, PID: pid}
	if uid == 0 {
		s.User = "root"
	}
	u, err := m.Accounts.UserByUID(uid)
	if err != nil {
		if uid != 0 {
			return s, fmt.Errorf("uid %d has no account: %w", uid, err)
		}
	} else {
		s.User = u.Name
	}
	if s.User != "" {
		groups, err := m.Accounts.GroupsOf(s.User)
		if err != nil {
			return s, err
		}
		s.Groups = groups
	}
	return s, nil
}

// Defs returns the module's operations.
func (m *Module) Defs() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpWhoami, Resource: module.NoResource, Handler: m.whoami},
		{Op: api.OpPolicyShow, Resource: module.SystemResource, Handler: m.policyShow},
		{Op: api.OpPolicySetAdminGroups, Resource: module.SystemResource, Handler: m.setAdmins(api.OpPolicySetAdminGroups)},
		{Op: api.OpPolicySetAdminUsers, Resource: module.SystemResource, Handler: m.setAdmins(api.OpPolicySetAdminUsers)},
		{Op: api.OpPolicyGrant, Resource: module.SystemResource, Handler: m.grant},
		{Op: api.OpPolicyRevoke, Resource: module.SystemResource, Handler: m.revoke},
	}
}

// Recoverers returns journal recoverers for the module's write types.
func (m *Module) Recoverers() map[string]journal.Recoverer {
	out := map[string]journal.Recoverer{}
	for _, op := range []api.Op{api.OpPolicySetAdminGroups, api.OpPolicySetAdminUsers, api.OpPolicyGrant, api.OpPolicyRevoke} {
		out[string(op)] = journal.Recoverer{}
	}
	return out
}

func (m *Module) whoami(c *module.Call) (any, error) {
	role := "anyone"
	if c.Grant.Full() {
		role = "admin"
	}
	r := api.WhoamiResult{UID: c.Subject.UID, User: c.Subject.User, Groups: c.Subject.Groups, Role: role}
	if m.Unread != nil {
		r.Unread = m.Unread(c.Ctx, c.Subject, c.Grant.Full())
	}
	return r, nil
}

func grantAPI(g access.GroupGrant) api.GroupGrant {
	return api.GroupGrant{ID: g.ID, Group: g.Group, Ops: g.Ops, Note: g.Note, CreatedBy: g.CreatedBy, CreatedAt: g.CreatedAt,
		Selector: api.ServiceSelector{Names: g.Selector.Names, Kinds: g.Selector.Kinds, PlainOnly: g.Selector.PlainOnly}}
}

func (m *Module) policyShow(c *module.Call) (any, error) {
	var res api.PolicyResult
	err := m.Store.Read(c.Ctx, func(tx port.Tx) error {
		pol, err := tx.GetPolicy()
		if err != nil {
			return err
		}
		gs, err := tx.ListGrants()
		if err != nil {
			return err
		}
		res = api.PolicyResult{AdminGroups: pol.AdminGroups, AdminUsers: pol.AdminUsers, Grants: []api.GroupGrant{}}
		for _, g := range gs {
			res.Grants = append(res.Grants, grantAPI(g))
		}
		return nil
	})
	return res, err
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func (m *Module) setAdmins(which api.Op) module.Handler {
	return func(c *module.Call) (any, error) {
		var names []string
		groups := which == api.OpPolicySetAdminGroups
		if groups {
			names = c.Params.(*api.PolicyGroupsParams).Groups
			if len(names) == 0 || len(names) > 16 {
				return nil, fault.New(fault.Invalid, "1..16 groups required")
			}
		} else {
			names = c.Params.(*api.PolicyUsersParams).Users
			if len(names) > 16 {
				return nil, fault.New(fault.Invalid, "at most 16 users")
			}
		}
		for _, n := range names {
			if groups {
				if err := validate.UserName(n, "group"); err != nil {
					return nil, err
				}
				if _, err := m.Accounts.Group(n); err != nil {
					return nil, fault.New(fault.NotFound, "group %s does not exist", n)
				}
				if account.ReservedUsers[n] && n != "root" {
					return nil, fault.New(fault.Invalid, "group %s cannot be an admin group", n)
				}
			} else {
				if err := validate.UserName(n, "user"); err != nil {
					return nil, err
				}
				if _, err := m.Accounts.User(n); err != nil {
					return nil, fault.New(fault.NotFound, "user %s does not exist", n)
				}
			}
		}
		names = uniqueSorted(names)
		if names == nil {
			names = []string{}
		}
		var cur port.Policy
		if err := m.Store.Read(c.Ctx, func(tx port.Tx) error { var err error; cur, err = tx.GetPolicy(); return err }); err != nil {
			return nil, err
		}
		next := cur
		if groups {
			next.AdminGroups = names
		} else {
			next.AdminUsers = names
		}
		// An admin must not lock themselves (and everyone but root) out.
		if c.Subject.UID != 0 && !listed(c.Subject, next) {
			return nil, fault.New(fault.Conflict, "the new admin lists would remove your own admin role")
		}
		op, err := m.Journal.Begin(c.Ctx, string(which), "policy", c.Subject.UID, names, nil)
		if err != nil {
			return nil, err
		}
		c.OpID = op.ID()
		if err := op.Commit(c.Ctx, func(tx port.Tx) error {
			pol, err := tx.GetPolicy()
			if err != nil {
				return err
			}
			if groups {
				pol.AdminGroups = names
			} else {
				pol.AdminUsers = names
			}
			return tx.SetPolicy(pol)
		}); err != nil {
			return nil, op.Abort(c.Ctx, err)
		}
		return api.OpResult{OpID: op.ID(), Message: "admin list set"}, nil
	}
}

func listed(s access.Subject, p port.Policy) bool {
	for _, u := range p.AdminUsers {
		if u == s.User {
			return true
		}
	}
	return s.MemberOf(p.AdminGroups)
}

func (m *Module) grant(c *module.Call) (any, error) {
	p := c.Params.(*api.PolicyGrantParams)
	if err := validate.UserName(p.Group, "group"); err != nil {
		return nil, err
	}
	if _, err := m.Accounts.Group(p.Group); err != nil {
		return nil, fault.New(fault.NotFound, "group %s does not exist", p.Group)
	}
	if len(p.Ops) == 0 || len(p.Ops) > 32 {
		return nil, fault.New(fault.Invalid, "1..32 operations required")
	}
	ops := uniqueSorted(p.Ops)
	for _, op := range ops {
		if m.Delegable == nil || !m.Delegable(op) {
			return nil, fault.New(fault.Invalid, "%s is non-delegable: only service operations can be granted to a group", op)
		}
	}
	for _, n := range p.Services {
		if err := validate.ServiceName(n); err != nil {
			return nil, err
		}
	}
	if len(p.Note) > 200 || strings.ContainsAny(p.Note, "\n\r") {
		return nil, fault.New(fault.Invalid, "note: one line, at most 200 characters")
	}
	g := access.GroupGrant{Group: p.Group, Ops: ops, Note: p.Note, CreatedBy: c.Subject.User, CreatedAt: m.Env.Now().Unix(),
		Selector: access.ServiceSelector{Names: uniqueSorted(p.Services), Kinds: uniqueSorted(p.Kinds), PlainOnly: !p.AllowPrivileged}}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpPolicyGrant), p.Group, c.Subject.UID, grantAPI(g), nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	var id int64
	if err := op.Commit(c.Ctx, func(tx port.Tx) error { var err error; id, err = tx.AddGrant(g); return err }); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	return api.PolicyGrantResult{ID: id}, nil
}

func (m *Module) revoke(c *module.Call) (any, error) {
	p := c.Params.(*api.PolicyRevokeParams)
	if p.ID <= 0 {
		return nil, fault.New(fault.Invalid, "grant id required")
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpPolicyRevoke), fmt.Sprint(p.ID), c.Subject.UID, p, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	if err := op.Commit(c.Ctx, func(tx port.Tx) error { return tx.DeleteGrant(p.ID) }); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	return api.OpResult{OpID: op.ID(), Message: "grant revoked"}, nil
}

// Lookup resolves a subject by user name (policy.explain --as).
func (m *Module) Lookup(ctx context.Context, name string) (access.Subject, error) {
	u, err := m.Accounts.User(name)
	if err != nil {
		return access.Subject{}, fault.New(fault.NotFound, "user %s does not exist", name)
	}
	return m.Resolve(ctx, u.UID, u.GID, 0)
}
