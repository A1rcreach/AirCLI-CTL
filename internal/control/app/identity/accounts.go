package identity

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// accountOps is the administration of the account directory. Role grants belong
// exclusively to control/app/policy (access.grant.*).
func (m *Module) accountOps() []module.OpDef {
	named := func(_ context.Context, _ module.Caller, params any) (module.Resource, error) {
		var n string
		switch p := params.(type) {
		case *api.NameParams:
			n = p.Name
		case *api.AccountCreateParams:
			n = p.Name
		case *api.AccountBindParams:
			n = p.Name
		}
		return module.OwnedResource(module.Account, n, n), nil
	}
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	local, standard, critical := module.Write, api.ConfirmStandard, api.ConfirmCritical
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpIdentityAccountList, Meta: auth, Effect: module.Read, Resource: module.SystemResource, ListFilter: accountItems()}, m.accountList),
		module.Typed(module.OpDef{Op: api.OpIdentityAccountCreate, Meta: auth, Effect: local, Confirm: standard, Resource: named}, m.accountCreate),
		module.Typed(module.OpDef{Op: api.OpIdentityAccountDelete, Meta: auth, Effect: local, Confirm: critical, Resource: named}, m.change(true, func(a *port.Account) error { return errDelete })),
		module.Typed(module.OpDef{Op: api.OpIdentityAccountDisable, Meta: auth, Effect: local, Confirm: critical, Resource: named}, m.change(true, func(a *port.Account) error { a.Disabled = true; return nil })),
		module.Typed(module.OpDef{Op: api.OpIdentityAccountEnable, Meta: auth, Effect: local, Confirm: standard, Resource: named}, m.change(false, func(a *port.Account) error { a.Disabled = false; return nil })),
		module.Typed(module.OpDef{Op: api.OpIdentityAccountBind, Meta: auth, Effect: local, Confirm: critical, Resource: named}, m.bind),
		module.Typed(module.OpDef{Op: api.OpIdentityAccountUnbind, Meta: auth, Effect: local, Confirm: critical, Resource: named}, m.change(false, func(a *port.Account) error { a.HostUser, a.HostUID = "", 0; return nil })),
	}
}

var errDelete = errors.New("delete")

func missingAccount(name string) error {
	return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "account", "name": fmt.Sprint(name)}, "account %s does not exist", name)
}

func requireAccount(r Repo, name string) (port.Account, error) {
	a, found, err := r.Account(name)
	if err != nil {
		return port.Account{}, err
	}
	if !found {
		return port.Account{}, missingAccount(name)
	}
	return a, nil
}

func accountName(n string) error {
	if err := did.ValidName(n, "account"); err != nil {
		return err
	}
	if n == did.Root || n == did.CTLService || n == did.RemoteCLI {
		return fault.User(fault.Invalid, "err.detail.identity.is_reserved", map[string]string{"name": fmt.Sprint(n)}, "%s is reserved", n)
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

func (m *Module) accountList(c module.TypedCall[api.Empty]) (any, error) {
	var as []port.Account
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		as, err = r.ListAccounts()
		return err
	}); err != nil {
		return nil, err
	}
	var held map[string][]string
	if m.Assignments != nil {
		var err error
		held, err = m.Assignments(c.Ctx)
		if err != nil {
			return nil, err
		}
	}
	out := make([]api.AccountInfo, 0, len(as))
	for _, a := range as {
		out = append(out, info(a, held[a.User]))
	}
	return out, nil
}

func (m *Module) host(name string) (string, uint32, error) {
	if err := did.ValidName(name, "host"); err != nil {
		return "", 0, err
	}
	u, err := m.Hosts.User(name)
	if err != nil {
		return "", 0, fault.User(fault.NotFound, "err.detail.identity.host_account_does_not_exist", map[string]string{"account": fmt.Sprint(name)}, "host account %s does not exist", name)
	}
	if u.UID == 0 {
		return "", 0, fault.User(fault.Invalid, "err.detail.identity.root_needs_binding_uid_0_always", nil, "root needs no binding: uid 0 is always admin")
	}
	if m.ServiceUID != 0 && u.UID == m.ServiceUID {
		return "", 0, fault.User(fault.Invalid, "err.detail.identity.is_the_control_service_account", map[string]string{"name": fmt.Sprint(name)}, "%s is the control service account", name)
	}
	return u.Name, u.UID, nil
}

func (m *Module) accountCreate(c module.TypedCall[api.AccountCreateParams]) (any, error) {
	p := c.Params
	if err := accountName(p.Name); err != nil {
		return nil, err
	}
	if err := did.ValidNote(p.Note); err != nil {
		return nil, err
	}
	now := m.Env.Now().Unix()
	a := port.Account{User: p.Name, Note: p.Note, CreatedAt: now, UpdatedAt: now}
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		_, found, err := r.Account(p.Name)
		if err != nil {
			return err
		}
		if found {
			return fault.User(fault.Conflict, "err.detail.identity.account_exists", map[string]string{"account": fmt.Sprint(p.Name)}, "account %s exists", p.Name)
		}
		return r.PutAccount(a)
	}); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.account_created_grant", "name", p.Name)}, nil
}

func (m *Module) change(revoke bool, f func(a *port.Account) error) func(module.TypedCall[api.NameParams]) (any, error) {
	return func(c module.TypedCall[api.NameParams]) (any, error) {
		return m.applyChange(c.Call, revoke, f)
	}
}

func (m *Module) applyChange(c *module.Call, revoke bool, f func(a *port.Account) error) (any, error) {
	name := c.Grant.Resource.ID
	var ended []string
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		a, err := requireAccount(r, name)
		if err != nil {
			return err
		}
		if revoke {
			ss, err := r.ListSessions(name)
			if err != nil {
				return err
			}
			for _, s := range ss {
				ended = append(ended, s.ID)
			}
			if _, err := r.DeleteSessionsOf(name); err != nil {
				return err
			}
		}
		switch err := f(&a); {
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
	m.notifySessionsEnded(port.Detached(c.Ctx), ended)
	if revoke && m.OnAccountEnded != nil {
		if err := m.OnAccountEnded(port.Detached(c.Ctx), name); err != nil {
			// Account is already disabled or deleted; sweep reclaims remaining grants.
			slog.Error("jit revoke after account disable or delete failed", "account", name, "err", err)
		}
	}
	return api.OpResult{Text: api.Result("result.identity.account_updated", "name", name)}, nil
}

func (m *Module) bind(c module.TypedCall[api.AccountBindParams]) (any, error) {
	p := c.Params
	name, uid, err := m.host(p.Host)
	if err != nil {
		return nil, err
	}
	return m.applyChange(c.Call, false, func(a *port.Account) error { a.HostUser, a.HostUID = name, uid; return nil })
}

func accountItems() *module.ListFilter {
	return module.SliceItems(api.OpIdentityAccountList, module.Account, func(a api.AccountInfo) string { return a.Name })
}
