package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func (m *Module) sessionOps() []module.OpDef {
	owner := module.TypedResourceLoader(func(_ context.Context, c module.Caller, p *api.SessionListParams) (module.Resource, error) {
		u := p.Account
		if u == "" {
			u = c.User
		}
		return module.OwnedResource(module.Session, u, u), nil
	})
	of := module.TypedResourceLoader(func(ctx context.Context, _ module.Caller, p *api.SessionRevokeParams) (module.Resource, error) {
		id := p.ID
		if id == "" {
			return module.NamedResource(module.Session, ""), nil
		}
		var s port.Session
		err := m.Store.Read(ctx, func(tx Repo) error { var err error; s, err = tx.SessionByID(id); return err })
		if errors.Is(err, fault.NotFound) {
			return module.NamedResource(module.Session, id), nil
		}
		return module.OwnedResource(module.Session, id, s.User), err
	})
	all := module.TypedResourceLoader(func(_ context.Context, _ module.Caller, p *api.SessionRevokeAllParams) (module.Resource, error) {
		u := p.Account
		return module.OwnedResource(module.Session, u, u), nil
	})
	ownMeta := api.OpMeta{Mode: api.ModeAuthorized, OwnerRelation: true}
	authMeta := api.OpMeta{Mode: api.ModeAuthorized}
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpIdentitySessionList, Meta: ownMeta, Effect: module.Read, Resource: owner}, m.sessionList),
		module.Typed(module.OpDef{Op: api.OpIdentitySessionRevoke, Meta: ownMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: of}, m.sessionRevoke),
		module.Typed(module.OpDef{Op: api.OpIdentitySessionRevokeAll, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: all}, m.sessionRevokeAll),
	}
}

func (m *Module) sessionList(c module.TypedCall[api.SessionListParams]) (any, error) {
	u := c.Params.Account
	if u == "" {
		u = c.Caller.User
	}
	var ss []port.Session
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		if _, err := requireAccount(r, u); err != nil {
			return err
		}
		var err error
		ss, err = r.ListSessions(u)
		return err
	}); err != nil {
		return nil, err
	}
	now := m.Env.Now().Unix()
	out := api.SessionListResult{Sessions: []api.SessionInfo{}}
	for _, s := range ss {
		if s.ExpiresAt <= now {
			continue
		}
		out.Sessions = append(out.Sessions, api.SessionInfo{ID: s.ID, Account: s.User, Via: s.Via, CreatedAt: s.CreatedAt, LastSeenAt: s.LastSeenAt,
			ExpiresAt: s.ExpiresAt, Current: s.ID == c.Caller.Session})
	}
	return out, nil
}

func (m *Module) sessionRevoke(c module.TypedCall[api.SessionRevokeParams]) (any, error) {
	id := c.Params.ID
	if id == "" {
		return nil, fault.User(fault.Invalid, "err.detail.identity.name_the_session_id", nil, "name the session (id)")
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.RevokeSession(id) }); err != nil {
		return nil, err
	}
	m.notifySessionsEnded(port.Detached(c.Ctx), []string{id})
	return api.OpResult{Text: api.Result("result.identity.session_revoked", "id", id)}, nil
}

func (m *Module) sessionRevokeAll(c module.TypedCall[api.SessionRevokeAllParams]) (any, error) {
	u := c.Params.Account
	if u == "" {
		return nil, fault.User(fault.Invalid, "err.detail.identity.name_the_account_user", nil, "name the account (user)")
	}
	var n int64
	var ended []string
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		if _, err := requireAccount(r, u); err != nil {
			return err
		}
		ss, err := r.ListSessions(u)
		if err != nil {
			return err
		}
		for _, s := range ss {
			ended = append(ended, s.ID)
		}
		n, err = r.DeleteSessionsOf(u)
		return err
	}); err != nil {
		return nil, err
	}
	m.notifySessionsEnded(port.Detached(c.Ctx), ended)
	return api.OpResult{Text: api.Result("result.identity.sessions_revoked", "n", fmt.Sprint(n), "account", u), Detail: map[string]any{"revoked": n}}, nil
}
