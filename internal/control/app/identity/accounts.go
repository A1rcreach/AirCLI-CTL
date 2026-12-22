package identity

import (
	"fmt"
	"context"
	"errors"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// accountOps is the administration of the account directory. Role grants belong
// exclusively to control/app/policy (access.grant.*).
func (m *Module) accountOps() []module.OpDef {
	named := func(_ context.Context, _ module.Caller, params any) (policy.Resource, error) {
		var n string
		switch p := params.(type) {
		case *api.NameParams:
			n = p.Name
		case *api.AccountCreateParams:
			n = p.Name
		case *api.AccountBindParams:
			n = p.Name
		}
		return policy.OwnedResource(policy.Account, n, n), nil
	}
	auth := policy.OpMeta{Mode: policy.ModeAuthorized}
	local, standard, critical := module.Write, api.ConfirmStandard, api.ConfirmCritical
	return []module.OpDef{
		{Op: api.OpIdentityAccountList, Meta: auth, Effect: module.Read, Resource: module.SystemResource, Handler: m.accountList, Items: accountItems()},
		{Op: api.OpIdentityAccountCreate, Meta: auth, Effect: local, Confirm: standard, Resource: named, Handler: m.accountCreate},
		{Op: api.OpIdentityAccountDelete, Meta: auth, Effect: local, Confirm: critical, Resource: named, Handler: m.change(true, func(a *port.Account, _ any) error { return errDelete })},
		{Op: api.OpIdentityAccountDisable, Meta: auth, Effect: local, Confirm: critical, Resource: named, Handler: m.change(true, func(a *port.Account, _ any) error { a.Disabled = true; return nil })},
		{Op: api.OpIdentityAccountEnable, Meta: auth, Effect: local, Confirm: standard, Resource: named, Handler: m.change(false, func(a *port.Account, _ any) error { a.Disabled = false; return nil })},
		{Op: api.OpIdentityAccountBind, Meta: auth, Effect: local, Confirm: critical, Resource: named, Handler: m.bind},
		{Op: api.OpIdentityAccountUnbind, Meta: auth, Effect: local, Confirm: critical, Resource: named, Handler: m.change(false, func(a *port.Account, _ any) error { a.HostUser, a.HostUID = "", 0; return nil })},
	}
}

var errDelete = errors.New("delete")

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

func (m *Module) accountList(c *module.Call) (any, error) {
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

func (m *Module) accountCreate(c *module.Call) (any, error) {
	p := c.Params.(*api.AccountCreateParams)
	if err := accountName(p.Name); err != nil {
		return nil, err
	}
	if len(p.Note) > 200 || strings.ContainsAny(p.Note, "\n\r") {
		return nil, fault.User(fault.Invalid, "err.detail.access.note_one_line_most_200_characters", nil, "note: one line, at most 200 characters")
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
			return fault.User(fault.Conflict, "err.detail.identity.account_exists", map[string]string{"account": fmt.Sprint(p.Name)}, "account %s exists", p.Name)
		}
		return r.PutAccount(a)
	}); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.account_created_grant", "name", p.Name)}, nil
}

func (m *Module) change(revoke bool, f func(a *port.Account, params any) error) module.Handler {
	return func(c *module.Call) (any, error) {
		name := c.Grant.Resource.Name
		err := m.Store.Write(c.Ctx, func(r Repo) error {
			a, err := r.Account(name)
			if errors.Is(err, fault.NotFound) {
				return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "account", "name": fmt.Sprint(name)}, "account %s does not exist", name)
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
		return api.OpResult{Text: api.Result("result.identity.account_updated", "name", name)}, nil
	}
}

func (m *Module) bind(c *module.Call) (any, error) {
	p := c.Params.(*api.AccountBindParams)
	name, uid, err := m.host(p.Host)
	if err != nil {
		return nil, err
	}
	return m.change(false, func(a *port.Account, _ any) error { a.HostUser, a.HostUID = name, uid; return nil })(c)
}

func accountItems() *module.ListItems {
	return module.SliceItems(api.OpIdentityAccountList, policy.Account, func(a api.AccountInfo) string { return a.Name })
}
