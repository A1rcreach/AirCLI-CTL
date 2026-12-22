package identity

import (
	"context"
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func (m *Module) sessionOps() []module.OpDef {
	owner := func(_ context.Context, c module.Caller, params any) (policy.Resource, error) {
		u := params.(*api.SessionListParams).Account
		if u == "" {
			u = c.User
		}
		return policy.OwnedResource(policy.Session, u, u), nil
	}
	of := func(ctx context.Context, _ module.Caller, params any) (policy.Resource, error) {
		id := params.(*api.SessionRevokeParams).ID
		if id == "" {
			return policy.NamedResource(policy.Session, ""), nil
		}
		var s port.Session
		err := m.Store.Read(ctx, func(tx Repo) error { var err error; s, err = tx.SessionByID(id); return err })
		if errors.Is(err, fault.NotFound) {
			return policy.NamedResource(policy.Session, id), nil
		}
		return policy.OwnedResource(policy.Session, id, s.User), err
	}
	all := func(_ context.Context, _ module.Caller, params any) (policy.Resource, error) {
		u := params.(*api.SessionRevokeAllParams).Account
		return policy.OwnedResource(policy.Session, u, u), nil
	}
	ownMeta := policy.OpMeta{Mode: policy.ModeAuthorized, OwnerRelation: true}
	authMeta := policy.OpMeta{Mode: policy.ModeAuthorized}
	return []module.OpDef{
		{Op: api.OpIdentitySessionList, Meta: ownMeta, Effect: module.Read, Resource: owner, Handler: m.sessionList},
		{Op: api.OpIdentitySessionRevoke, Meta: ownMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: of, Handler: m.sessionRevoke},
		{Op: api.OpIdentitySessionRevokeAll, Meta: authMeta, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: all, Handler: m.sessionRevokeAll},
	}
}

func (m *Module) sessionList(c *module.Call) (any, error) {
	u := c.Params.(*api.SessionListParams).Account
	if u == "" {
		u = c.Caller.User
	}
	var ss []port.Session
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		if _, err := r.Account(u); err != nil {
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

func (m *Module) sessionRevoke(c *module.Call) (any, error) {
	id := c.Params.(*api.SessionRevokeParams).ID
	if id == "" {
		return nil, fault.User(fault.Invalid, "err.detail.identity.name_the_session_id", nil, "name the session (id)")
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.RevokeSession(id) }); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.session_revoked", "id", id)}, nil
}

func (m *Module) sessionRevokeAll(c *module.Call) (any, error) {
	u := c.Params.(*api.SessionRevokeAllParams).Account
	if u == "" {
		return nil, fault.User(fault.Invalid, "err.detail.identity.name_the_account_user", nil, "name the account (user)")
	}
	var n int64
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		if _, err := r.Account(u); err != nil {
			return err
		}
		var err error
		n, err = r.DeleteSessionsOf(u)
		return err
	}); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.sessions_revoked", "n", fmt.Sprint(n), "account", u), Detail: map[string]any{"revoked": n}}, nil
}
