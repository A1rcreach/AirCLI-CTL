package identity

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

const apiTokenPrefix = "actl_"

func (m *Module) tokenOps() []module.OpDef {
	owner := module.TypedResourceLoader(func(_ context.Context, c module.Caller, p *api.APITokenListParams) (module.Resource, error) {
		u := p.Account
		if u == "" {
			u = c.User
		}
		return module.OwnedResource(module.Session, u, u), nil
	})
	of := module.TypedResourceLoader(func(ctx context.Context, _ module.Caller, p *api.APITokenRevokeParams) (module.Resource, error) {
		id := p.ID
		if id == "" {
			return module.NamedResource(module.Session, ""), nil
		}
		var tok port.APIToken
		err := m.Store.Read(ctx, func(tx Repo) error { var err error; tok, err = tx.APITokenByID(id); return err })
		if errors.Is(err, fault.NotFound) {
			return module.NamedResource(module.Session, id), nil
		}
		return module.OwnedResource(module.Session, id, tok.Account), err
	})
	self := api.OpMeta{Mode: api.ModeSelf}
	ownMeta := api.OpMeta{Mode: api.ModeAuthorized, OwnerRelation: true}
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpIdentityTokenCreate, Meta: self, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: module.NoResource}, m.tokenCreate),
		module.Typed(module.OpDef{Op: api.OpIdentityTokenList, Meta: ownMeta, Effect: module.Read, Resource: owner}, m.tokenList),
		module.Typed(module.OpDef{Op: api.OpIdentityTokenRevoke, Meta: ownMeta, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: of}, m.tokenRevoke),
	}
}

func (m *Module) tokenCreate(c module.TypedCall[api.APITokenCreateParams]) (any, error) {
	p := c.Params
	name := strings.TrimSpace(p.Name)
	if name == "" {
		return nil, fault.User(fault.Invalid, "err.detail.identity.token_name_required", nil, "token name required")
	}
	if c.Caller.User == "" || c.Caller.User == "root" {
		return nil, fault.User(fault.Denied, "err.detail.identity.scoped_api_tokens_belong_named_control", nil, "scoped API tokens belong to a named control-plane account")
	}
	now := m.Env.Now().Unix()
	var exp int64
	if p.ExpiresIn > 0 {
		exp = now + int64(p.ExpiresIn)
	}
	rawSecret := apiTokenPrefix + hex.EncodeToString(m.Env.IDs.Secret(32))
	id := m.Env.IDs.New()
	for _, n := range p.Nodes {
		if strings.TrimSpace(n) == "" {
			return nil, fault.User(fault.Invalid, "err.detail.identity.token_node_scope_cannot_contain_an_empty_node", nil, "token node scope cannot contain an empty node id")
		}
	}
	tok := port.APIToken{
		ID:          id,
		TokenSHA256: tokenHash(rawSecret),
		Account:     c.Caller.User,
		Name:        name,
		Ops:         append([]string{}, p.Ops...),
		Nodes:       append([]string{}, p.Nodes...),
		Services:    append([]string{}, p.Services...),
		ExpiresAt:   exp,
		CreatedAt:   now,
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		return r.AddAPIToken(tok)
	}); err != nil {
		return nil, err
	}
	return api.APITokenCreated{ID: id, Name: name, Token: rawSecret, ExpiresAt: exp}, nil
}

func (m *Module) tokenList(c module.TypedCall[api.APITokenListParams]) (any, error) {
	u := c.Params.Account
	if u == "" {
		u = c.Caller.User
	}
	var list []port.APIToken
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		list, err = r.ListAPITokens(u)
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]api.APITokenInfo, 0, len(list))
	for _, t := range list {
		out = append(out, api.APITokenInfo{
			ID: t.ID, Account: t.Account, Name: t.Name, Ops: t.Ops, Nodes: t.Nodes, Services: t.Services,
			ExpiresAt: t.ExpiresAt, LastUsedAt: t.LastUsedAt, RevokedAt: t.RevokedAt, CreatedAt: t.CreatedAt,
		})
	}
	return out, nil
}

func (m *Module) tokenRevoke(c module.TypedCall[api.APITokenRevokeParams]) (any, error) {
	id := c.Params.ID
	if id == "" {
		return nil, fault.User(fault.Invalid, "err.detail.identity.token_id_required", nil, "token id required")
	}
	now := m.Env.Now().Unix()
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		return r.RevokeAPIToken(id, now)
	}); err != nil {
		return nil, err
	}
	if m.OnTokenEnded != nil {
		if err := m.OnTokenEnded(port.Detached(c.Ctx), id); err != nil {
			slog.Error("jit revoke after api token revoke failed", "token_id", id, "err", err)
		}
	}
	return api.OpResult{Text: api.Result("result.identity.token_revoked", "id", id)}, nil
}

func (m *Module) bearerAPIToken(ctx context.Context, token, delegate, via string) (module.Caller, error) {
	now := m.Env.Now().Unix()
	var tok port.APIToken
	var a port.Account
	var tokErr, accErr error
	err := m.Store.Read(ctx, func(r Repo) error {
		tok, tokErr = r.APITokenByHash(tokenHash(token))
		if tokErr != nil || tok.RevokedAt > 0 || (tok.ExpiresAt > 0 && tok.ExpiresAt <= now) {
			return nil
		}
		a, accErr = requireAccount(r, tok.Account)
		return nil
	})
	if err != nil {
		return module.Caller{}, err
	}
	if errors.Is(tokErr, fault.NotFound) || tokErr != nil || tok.RevokedAt > 0 || (tok.ExpiresAt > 0 && tok.ExpiresAt <= now) {
		return module.Caller{}, fault.User(fault.Denied, "err.detail.identity.invalid_or_expired_api_token", nil, "invalid or expired API token")
	}
	if accErr != nil {
		return module.Caller{}, accErr
	}
	if a.Disabled {
		return module.Caller{}, fault.User(fault.Denied, "err.detail.identity.account_disabled", map[string]string{"name": fmt.Sprint(a.User)}, "account %s is disabled", a.User)
	}
	if now-tok.LastUsedAt >= int64(SessionTouch/time.Second) {
		_ = m.Store.Write(ctx, func(r Repo) error { return r.TouchAPIToken(tok.ID, now) })
	}
	c := callerOf(a)
	c.Delegate, c.Via = delegate, via
	c.TokenScopes = &module.TokenScopes{Ops: tok.Ops, Nodes: append([]string{}, tok.Nodes...), Services: tok.Services}
	c.TokenID = tok.ID
	return c, nil
}
