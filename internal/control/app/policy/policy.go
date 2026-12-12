// Package policy owns the access policy: the custom roles and their
// permissions (policy.show, policy.role.create/delete, policy.grant,
// policy.revoke). The built-in roles admin and member are not stored.
// Which role an account holds belongs to app/identity; deciding access
// belongs to control/app/authz.
package policy

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/validate"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Repo is what the module persists: the custom roles and permissions,
// and the accounts holding a role that is deleted.
type Repo interface {
	port.PolicyRepo
	port.IdentityRepo
}

// Module is the policy use-case module.
type Module struct {
	Env   module.Env
	Store port.UnitOfWork[Repo]
	// Classes are the policy classes of the daemon's operations (asked
	// over the link): a permission may name only service operations.
	Classes Classes
}

// Classes lists the daemon operations' policy classes.
type Classes interface {
	Classes(ctx context.Context) (map[string]policy.Class, error)
}

// RoleExists checks that a role can be assigned: built-in or defined.
func (m *Module) RoleExists(ctx context.Context, name string) error {
	if policy.BuiltinRole(name) {
		return nil
	}
	err := m.Store.Read(ctx, func(r Repo) error { _, err := r.Role(name); return err })
	if errors.Is(err, fault.NotFound) {
		return fault.New(fault.NotFound, "role %s does not exist", name)
	}
	return err
}

// Ops is the module's operation table. Its writes only touch the
// database: an unfinished one is rolled back.
// Name is the module name.
func (m *Module) Name() string { return "policy" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	sys, j := module.SystemResource, module.Write
	return []module.OpDef{
		{Op: api.OpPolicyShow, Class: policy.AdminOnly, Effect: module.Read, Resource: sys, Handler: m.policyShow},
		{Op: api.OpPolicyRoleCreate, Class: policy.AdminOnly, Effect: j, Confirm: module.ConfirmClick, Resource: sys, Handler: m.roleCreate},
		{Op: api.OpPolicyRoleDelete, Class: policy.AdminOnly, Effect: j, Confirm: module.ConfirmHold, Resource: sys, Handler: m.roleDelete},
		{Op: api.OpPolicyGrant, Class: policy.AdminOnly, Effect: j, Confirm: module.ConfirmHold, Resource: sys, Handler: m.grant},
		{Op: api.OpPolicyRevoke, Class: policy.AdminOnly, Effect: j, Confirm: module.ConfirmHold, Resource: sys, Handler: m.revoke},
	}
}

func permissionAPI(g policy.Permission) api.Permission {
	return api.Permission{ID: g.ID, Role: g.Role, Ops: g.Ops, Note: g.Note, CreatedBy: g.CreatedBy, CreatedAt: g.CreatedAt,
		Selector: api.ServiceSelector{Names: g.Selector.Names, Kinds: g.Selector.Kinds, PlainOnly: g.Selector.PlainOnly}}
}

func (m *Module) policyShow(c *module.Call) (any, error) {
	res := api.PolicyResult{Roles: []api.Role{
		{Name: policy.RoleAdmin, Builtin: true, Note: "everything"},
		{Name: policy.RoleMember, Builtin: true, Note: "public reads and own resources"},
	}, Permissions: []api.Permission{}}
	err := m.Store.Read(c.Ctx, func(tx Repo) error {
		rs, err := tx.ListRoles()
		if err != nil {
			return err
		}
		for _, r := range rs {
			res.Roles = append(res.Roles, api.Role{Name: r.Name, Note: r.Note, CreatedBy: r.CreatedBy, CreatedAt: r.CreatedAt})
		}
		gs, err := tx.ListPermissions()
		if err != nil {
			return err
		}
		for _, g := range gs {
			res.Permissions = append(res.Permissions, permissionAPI(g))
		}
		return nil
	})
	return res, err
}

func uniqueSorted(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func note(n string) error {
	if len(n) > 200 || strings.ContainsAny(n, "\n\r") {
		return fault.New(fault.Invalid, "note: one line, at most 200 characters")
	}
	return nil
}

// customRole validates the name of a custom role.
func customRole(name string) error {
	if err := identity.ValidName(name, "role"); err != nil {
		return err
	}
	if policy.BuiltinRole(name) {
		return fault.New(fault.Invalid, "%s is a built-in role", name)
	}
	return nil
}

func (m *Module) roleCreate(c *module.Call) (any, error) {
	p := c.Params.(*api.PolicyRoleParams)
	if err := customRole(p.Name); err != nil {
		return nil, err
	}
	if err := note(p.Note); err != nil {
		return nil, err
	}
	r := policy.Role{Name: p.Name, Note: p.Note, CreatedBy: c.Caller.User, CreatedAt: m.Env.Now().Unix()}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		if _, err := tx.Role(p.Name); err == nil {
			return fault.New(fault.Conflict, "role %s exists", p.Name)
		}
		return tx.PutRole(r)
	}); err != nil {
		return nil, err
	}
	return api.OpResult{Message: "role " + p.Name + " created"}, nil
}

// roleDelete deletes a custom role and its permissions and moves its
// holders to the member role, in one transaction.
func (m *Module) roleDelete(c *module.Call) (any, error) {
	p := c.Params.(*api.NameParams)
	if err := customRole(p.Name); err != nil {
		return nil, err
	}
	now := m.Env.Now().Unix()
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		if err := tx.DeleteRole(p.Name); err != nil {
			return err
		}
		as, err := tx.ListAccounts()
		if err != nil {
			return err
		}
		for _, a := range as {
			if a.Role != p.Name {
				continue
			}
			a.Role, a.UpdatedAt = policy.RoleMember, now
			if err := tx.PutAccount(a); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return api.OpResult{Message: "role " + p.Name + " deleted"}, nil
}

func (m *Module) grant(c *module.Call) (any, error) {
	p := c.Params.(*api.PolicyGrantParams)
	if err := customRole(p.Role); err != nil {
		return nil, err
	}
	if len(p.Ops) == 0 || len(p.Ops) > 32 {
		return nil, fault.New(fault.Invalid, "1..32 operations required")
	}
	ops := uniqueSorted(p.Ops)
	classes, err := m.Classes.Classes(c.Ctx)
	if err != nil {
		return nil, err
	}
	for _, op := range ops {
		if !policy.Delegable(classes, op) {
			return nil, fault.New(fault.Invalid, "%s cannot be permitted to a role: only service operations can", op)
		}
	}
	for _, n := range p.Services {
		if err := validate.ServiceName(n); err != nil {
			return nil, err
		}
	}
	if err := note(p.Note); err != nil {
		return nil, err
	}
	g := policy.Permission{Role: p.Role, Ops: ops, Note: p.Note, CreatedBy: c.Caller.User, CreatedAt: m.Env.Now().Unix(),
		Selector: policy.ServiceSelector{Names: uniqueSorted(p.Services), Kinds: uniqueSorted(p.Kinds), PlainOnly: !p.AllowPrivileged}}
	var id int64
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		if _, err := tx.Role(p.Role); errors.Is(err, fault.NotFound) {
			return fault.New(fault.NotFound, "role %s does not exist", p.Role)
		} else if err != nil {
			return err
		}
		var err error
		id, err = tx.AddPermission(g)
		return err
	}); err != nil {
		return nil, err
	}
	return api.PolicyGrantResult{ID: id}, nil
}

func (m *Module) revoke(c *module.Call) (any, error) {
	p := c.Params.(*api.PolicyRevokeParams)
	if p.ID <= 0 {
		return nil, fault.New(fault.Invalid, "permission id required")
	}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error { return tx.DeletePermission(p.ID) }); err != nil {
		return nil, err
	}
	return api.OpResult{Message: "permission revoked"}, nil
}
