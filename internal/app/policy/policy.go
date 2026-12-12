// Package policy owns the access policy: the custom roles and their
// permissions (policy.show, policy.role.create/delete, policy.grant,
// policy.revoke). The built-in roles admin and member are not stored.
// Which role an account holds belongs to app/identity; deciding access
// belongs to app/authz.
package policy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{
	Module:   "policy",
	Owns:     []string{"PolicyRepo"},
	Provides: []module.Name{"policy.roles"},
	Emits:    []string{"role"},
}

// Repo is what the module persists: the custom roles and permissions.
type Repo = port.PolicyRepo

// Module is the policy use-case module.
type Module struct {
	Env     module.Env
	Store   port.UnitOfWork[Repo]
	Journal journal.Scope[Repo]
	// Delegable reports whether an op may be named by a permission
	// (the composition root derives it from the operation table).
	Delegable func(op string) bool
}

// RoleExists checks that a role can be assigned: built-in or defined.
func (m *Module) RoleExists(ctx context.Context, name string) error {
	if access.BuiltinRole(name) {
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
func (m *Module) Ops() []module.OpDef {
	sys, j := module.SystemResource, module.Journaled
	return []module.OpDef{
		{Op: api.OpPolicyShow, Class: access.AdminOnly, Effect: module.Read, Resource: sys, Handler: m.policyShow},
		{Op: api.OpPolicyRoleCreate, Class: access.AdminOnly, Effect: j, Confirm: module.ConfirmClick, Resource: sys, Handler: m.roleCreate},
		{Op: api.OpPolicyRoleDelete, Class: access.AdminOnly, Effect: j, Confirm: module.ConfirmHold, Resource: sys, Handler: m.roleDelete},
		{Op: api.OpPolicyGrant, Class: access.AdminOnly, Effect: j, Confirm: module.ConfirmHold, Resource: sys, Handler: m.grant},
		{Op: api.OpPolicyRevoke, Class: access.AdminOnly, Effect: j, Confirm: module.ConfirmHold, Resource: sys, Handler: m.revoke},
	}
}

func permissionAPI(g access.Permission) api.Permission {
	return api.Permission{ID: g.ID, Role: g.Role, Ops: g.Ops, Note: g.Note, CreatedBy: g.CreatedBy, CreatedAt: g.CreatedAt,
		Selector: api.ServiceSelector{Names: g.Selector.Names, Kinds: g.Selector.Kinds, PlainOnly: g.Selector.PlainOnly}}
}

func (m *Module) policyShow(c *module.Call) (any, error) {
	res := api.PolicyResult{Roles: []api.Role{
		{Name: access.RoleAdmin, Builtin: true, Note: "everything"},
		{Name: access.RoleMember, Builtin: true, Note: "public reads and own resources"},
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
	if err := validate.UserName(name, "role"); err != nil {
		return err
	}
	if access.BuiltinRole(name) {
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
	r := access.Role{Name: p.Name, Note: p.Note, CreatedBy: c.Subject.Name(), CreatedAt: m.Env.Now().Unix()}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpPolicyRoleCreate), p.Name, c.Subject.UID, p, func(tx Repo) error {
		if _, err := tx.Role(p.Name); err == nil {
			return fault.New(fault.Conflict, "role %s exists", p.Name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	if err := m.Journal.Commit(c.Ctx, op, func(tx Repo) error { return tx.PutRole(r) }); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	return api.OpResult{OpID: op.ID(), Message: "role " + p.Name + " created"}, nil
}

// roleDelete deletes a custom role and its permissions; app/identity
// observes role.deleted and moves its holders to the member role.
func (m *Module) roleDelete(c *module.Call) (any, error) {
	p := c.Params.(*api.NameParams)
	if err := customRole(p.Name); err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpPolicyRoleDelete), p.Name, c.Subject.UID, p, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	if err := m.Journal.Commit(c.Ctx, op, func(tx Repo) error { return tx.DeleteRole(p.Name) }); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	m.Env.Events.Publish(c.Ctx, "role.deleted", p.Name, "")
	return api.OpResult{OpID: op.ID(), Message: "role " + p.Name + " deleted"}, nil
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
	for _, op := range ops {
		if m.Delegable == nil || !m.Delegable(op) {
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
	g := access.Permission{Role: p.Role, Ops: ops, Note: p.Note, CreatedBy: c.Subject.Name(), CreatedAt: m.Env.Now().Unix(),
		Selector: access.ServiceSelector{Names: uniqueSorted(p.Services), Kinds: uniqueSorted(p.Kinds), PlainOnly: !p.AllowPrivileged}}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpPolicyGrant), p.Role, c.Subject.UID, permissionAPI(g), func(tx Repo) error {
		if _, err := tx.Role(p.Role); errors.Is(err, fault.NotFound) {
			return fault.New(fault.NotFound, "role %s does not exist", p.Role)
		} else if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	var id int64
	if err := m.Journal.Commit(c.Ctx, op, func(tx Repo) error { var err error; id, err = tx.AddPermission(g); return err }); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	return api.PolicyGrantResult{ID: id}, nil
}

func (m *Module) revoke(c *module.Call) (any, error) {
	p := c.Params.(*api.PolicyRevokeParams)
	if p.ID <= 0 {
		return nil, fault.New(fault.Invalid, "permission id required")
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpPolicyRevoke), fmt.Sprint(p.ID), c.Subject.UID, p, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	if err := m.Journal.Commit(c.Ctx, op, func(tx Repo) error { return tx.DeletePermission(p.ID) }); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	return api.OpResult{OpID: op.ID(), Message: "permission revoked"}, nil
}
