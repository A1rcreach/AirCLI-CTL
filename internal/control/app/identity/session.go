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

// sessionOps list and revoke login sessions: an account its own, an
// administrator anyone's, and every session of one account at once.
func (m *Module) sessionOps() []module.OpDef {
	owner := func(_ context.Context, c module.Caller, params any) (policy.Resource, error) {
		u := params.(*api.SessionListParams).Account
		if u == "" {
			u = c.User
		}
		return policy.Resource{Kind: policy.Session, Name: u, Owner: u}, nil
	}
	of := func(ctx context.Context, _ module.Caller, params any) (policy.Resource, error) {
		id := params.(*api.SessionRevokeParams).ID
		r := policy.Resource{Kind: policy.Session, Name: id}
		if id == "" {
			return r, nil
		}
		var s port.Session
		err := m.Store.Read(ctx, func(tx Repo) error { var err error; s, err = tx.SessionByID(id); return err })
		if errors.Is(err, fault.NotFound) {
			return r, nil
		}
		r.Owner = s.User
		return r, err
	}
	all := func(_ context.Context, _ module.Caller, params any) (policy.Resource, error) {
		u := params.(*api.SessionRevokeAllParams).Account
		return policy.Resource{Kind: policy.Session, Name: u, Owner: u}, nil
	}
	return []module.OpDef{
		{Op: api.OpIdentitySessionList, Class: policy.OwnerOrAdmin, Effect: module.Read, Resource: owner, Handler: m.sessionList},
		{Op: api.OpIdentitySessionRevoke, Class: policy.OwnerOrAdmin, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: of, Handler: m.sessionRevoke},
		{Op: api.OpIdentitySessionRevokeAll, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: all, Handler: m.sessionRevokeAll},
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

// sessionRevoke ends a session: its token is refused from the next
// request on (revoking the current one signs the caller out).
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

// sessionRevokeAll ends every session of an account (an administrator's
// answer to a lost device or a leaked cookie): each token is refused from
// the next request on; the account itself stays as it is.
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
