package identity

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// accountOps is the administration of the account store. Disabling,
// deleting and every change that takes rights away revoke the account's
// sessions in the same transaction.
func (m *Module) accountOps() []module.OpDef {
	named := func(_ context.Context, _ module.Caller, params any) (policy.Resource, error) {
		var n string
		switch p := params.(type) {
		case *api.NameParams:
			n = p.Name
		case *api.AccountCreateParams:
			n = p.Name
		case *api.AccountRoleParams:
			n = p.Name
		case *api.AccountBindParams:
			n = p.Name
		}
		return policy.Resource{Kind: policy.Account, Name: n, Owner: n}, nil
	}
	local, standard, critical := module.Write, api.ConfirmStandard, api.ConfirmCritical
	return []module.OpDef{
		{Op: api.OpIdentityAccountList, Class: policy.AdminOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.accountList},
		{Op: api.OpIdentityAccountCreate, Class: policy.AdminOnly, Effect: local, Confirm: standard, Resource: named, Handler: m.accountCreate},
		{Op: api.OpIdentityAccountDelete, Class: policy.AdminOnly, Effect: local, Confirm: critical, Resource: named, Handler: m.change(true, func(a *port.Account, _ any) error { return errDelete })},
		{Op: api.OpIdentityAccountDisable, Class: policy.AdminOnly, Effect: local, Confirm: critical, Resource: named, Handler: m.change(true, func(a *port.Account, _ any) error { a.Disabled = true; return nil })},
		{Op: api.OpIdentityAccountEnable, Class: policy.AdminOnly, Effect: local, Confirm: standard, Resource: named, Handler: m.change(false, func(a *port.Account, _ any) error { a.Disabled = false; return nil })},
		{Op: api.OpIdentityAccountRoleAdd, Class: policy.AdminOnly, Effect: local, Confirm: critical, Resource: named, Handler: m.roleAdd},
		{Op: api.OpIdentityAccountRoleRemove, Class: policy.AdminOnly, Effect: local, Confirm: critical, Resource: named, Handler: m.roleRemove},
		{Op: api.OpIdentityAccountBind, Class: policy.AdminOnly, Effect: local, Confirm: critical, Resource: named, Handler: m.bind},
		{Op: api.OpIdentityAccountUnbind, Class: policy.AdminOnly, Effect: local, Confirm: critical, Resource: named, Handler: m.change(false, func(a *port.Account, _ any) error { a.HostUser, a.HostUID = "", 0; return nil })},
	}
}

// errDelete marks a change that deletes the account.
var errDelete = errors.New("delete")

// accountName validates a new account name: a user-name shape that is
// not reserved for root or the control service.
func accountName(n string) error {
	if err := did.ValidName(n, "account"); err != nil {
		return err
	}
	if n == did.Root || n == did.CTLService || n == did.RemoteCLI {
		return fault.New(fault.Invalid, "%s is reserved", n)
	}
	return nil
}

func info(a port.Account, roles []string) api.AccountInfo {
	if roles == nil {
		roles = []string{}
	}
	return api.AccountInfo{Name: a.User, Roles: roles, Host: a.HostUser, HostUID: a.HostUID, Disabled: a.Disabled,
		Password: a.Hash != "", TOTP: a.TOTPSecret != nil, LockedUntil: a.LockedUntil, Note: a.Note, CreatedAt: a.CreatedAt}
}

func (m *Module) accountList(c *module.Call) (any, error) {
	out := []api.AccountInfo{}
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		as, err := r.ListAccounts()
		if err != nil {
			return err
		}
		held, err := r.Assignments()
		for _, a := range as {
			out = append(out, info(a, held[a.User]))
		}
		return err
	})
	return out, err
}

// host resolves a host account to bind.
func (m *Module) host(name string) (string, uint32, error) {
	if err := did.ValidName(name, "host"); err != nil {
		return "", 0, err
	}
	u, err := m.Hosts.User(name)
	if err != nil {
		return "", 0, fault.New(fault.NotFound, "host account %s does not exist", name)
	}
	if u.UID == 0 {
		return "", 0, fault.New(fault.Invalid, "root needs no binding: uid 0 is always admin")
	}
	if m.ServiceUID != 0 && u.UID == m.ServiceUID {
		return "", 0, fault.New(fault.Invalid, "%s is the control service account", name)
	}
	return u.Name, u.UID, nil
}

func (m *Module) accountCreate(c *module.Call) (any, error) {
	p := c.Params.(*api.AccountCreateParams)
	if err := accountName(p.Name); err != nil {
		return nil, err
	}
	if len(p.Note) > 200 || strings.ContainsAny(p.Note, "\n\r") {
		return nil, fault.New(fault.Invalid, "note: one line, at most 200 characters")
	}
	roles := slices.Clone(p.Roles)
	slices.Sort(roles)
	roles = slices.Compact(roles)
	for _, role := range roles {
		if err := m.Roles.RoleExists(c.Ctx, role); err != nil {
			return nil, err
		}
	}
	now := m.Env.Now().Unix()
	a := port.Account{User: p.Name, Note: p.Note, CreatedAt: now, UpdatedAt: now}
	if p.Host != "" {
		var err error
		if a.HostUser, a.HostUID, err = m.host(p.Host); err != nil {
			return nil, err
		}
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		if _, err := r.Account(p.Name); err == nil {
			return fault.New(fault.Conflict, "account %s exists", p.Name)
		}
		if err := r.PutAccount(a); err != nil {
			return err
		}
		for _, role := range roles {
			if err := r.Assign(p.Name, role); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	held := "no role: only its own resources"
	if len(roles) > 0 {
		held = "roles " + strings.Join(roles, ",")
	}
	return api.OpResult{Message: "account " + p.Name + " created (" + held + "); set its password with identity passwd"}, nil
}

// change applies f to an existing account; revoke ends its sessions.
func (m *Module) change(revoke bool, f func(a *port.Account, params any) error) module.Handler {
	return func(c *module.Call) (any, error) {
		name := c.Grant.Resource.Name
		err := m.Store.Write(c.Ctx, func(r Repo) error {
			a, err := r.Account(name)
			if errors.Is(err, fault.NotFound) {
				return fault.New(fault.NotFound, "account %s does not exist", name)
			}
			if err != nil {
				return err
			}
			if revoke {
				if _, err := r.DeleteSessionsOf(name); err != nil {
					return err
				}
			}
			switch err := f(&a, c.Params); {
			case errors.Is(err, errDelete):
				return r.DeleteAccount(name)
			case err != nil:
				return err
			}
			a.UpdatedAt = m.Env.Now().Unix()
			return r.PutAccount(a)
		})
		if err != nil {
			return nil, err
		}
		return api.OpResult{Message: "account " + name + " updated"}, nil
	}
}

// roleAdd assigns a role to an account; its roles combine as a union.
func (m *Module) roleAdd(c *module.Call) (any, error) {
	p := c.Params.(*api.AccountRoleParams)
	if err := m.Roles.RoleExists(c.Ctx, p.Role); err != nil {
		return nil, err
	}
	return m.assignment(c, p, true)
}

// roleRemove takes a role from an account. The next request is decided
// without it: sessions hold no rights.
func (m *Module) roleRemove(c *module.Call) (any, error) {
	return m.assignment(c, c.Params.(*api.AccountRoleParams), false)
}

// assignment gives (add) or takes a role in one transaction and answers
// what that changes for the account: the operations, each under its
// selector, that its other roles do not already grant. A dry run
// computes the same in a read transaction and writes nothing.
func (m *Module) assignment(c *module.Call, p *api.AccountRoleParams, add bool) (any, error) {
	res := api.AccountRoleResult{Account: p.Name, Role: p.Role, DryRun: p.DryRun}
	run := m.Store.Write
	if p.DryRun {
		run = m.Store.Read
	}
	if err := run(c.Ctx, func(r Repo) error {
		if _, err := r.Account(p.Name); errors.Is(err, fault.NotFound) {
			return fault.New(fault.NotFound, "account %s does not exist", p.Name)
		} else if err != nil {
			return err
		}
		held, err := r.RolesOf(p.Name)
		if err != nil {
			return err
		}
		switch {
		case add && slices.Contains(held, p.Role):
			return fault.New(fault.Conflict, "account %s already holds the role %s", p.Name, p.Role)
		case !add && !slices.Contains(held, p.Role):
			return fault.New(fault.NotFound, "account %s does not hold the role %s", p.Name, p.Role)
		}
		others := slices.DeleteFunc(slices.Clone(held), func(r string) bool { return r == p.Role })
		if res.Change, err = m.assignmentChange(r, others, p.Role, add); err != nil {
			return err
		}
		if p.DryRun {
			return nil
		}
		if add {
			err = r.Assign(p.Name, p.Role)
		} else {
			err = r.Unassign(p.Name, p.Role)
		}
		if err != nil {
			return err
		}
		module.Crashpoint("ctl.assignment:before-commit")
		return nil
	}); err != nil {
		return nil, err
	}
	if !p.DryRun {
		module.Crashpoint("ctl.assignment:after")
	}
	return res, nil
}

// assignmentChange is what giving (or taking) role changes for an account
// that keeps the roles others.
func (m *Module) assignmentChange(r Repo, others []string, role string, add bool) (api.RoleChange, error) {
	if role == policy.RoleAdmin {
		return api.RoleChange{Added: []api.RoleRule{}, Removed: []api.RoleRule{}, Admin: true, Accounts: 1}, nil
	}
	rules := func(roles []string) ([]policy.Rule, error) {
		vs, err := r.Current(roles)
		var out []policy.Rule
		for _, v := range vs {
			out = append(out, v.Rules...)
		}
		return out, err
	}
	kept, err := rules(others)
	if err != nil {
		return api.RoleChange{}, err
	}
	own, err := rules([]string{role})
	if err != nil {
		return api.RoleChange{}, err
	}
	with := append(slices.Clone(kept), own...)
	if !add {
		kept, with = with, kept
	}
	return m.Roles.Change(kept, with, 1), nil
}

func (m *Module) bind(c *module.Call) (any, error) {
	p := c.Params.(*api.AccountBindParams)
	name, uid, err := m.host(p.Host)
	if err != nil {
		return nil, err
	}
	return m.change(false, func(a *port.Account, _ any) error { a.HostUser, a.HostUID = name, uid; return nil })(c)
}
