package node

import (
	"fmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func (m *Module) tokenCreate(c module.TypedCall[api.NodeTokenCreateParams]) (any, error) {
	p := c.Params
	kind := dn.TokenKind(p.Kind)
	if kind != dn.TokenOnce && kind != dn.TokenReusable {
		return nil, fault.User(fault.Invalid, "err.detail.node.kind_must_be_once_or_reusable", nil, "kind must be once or reusable")
	}
	uses := p.Uses
	if kind == dn.TokenOnce {
		uses = 1
	} else if uses == 0 {
		uses = -1
	} else if uses < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.node.uses_must_be_0", nil, "uses must be >= 0")
	}
	secret := m.Env.IDs.Token()
	id := m.Env.IDs.New()
	now := m.now()
	var exp int64
	if p.ExpiresIn > 0 {
		exp = now + int64(p.ExpiresIn)
	}
	tok := dn.JoinToken{ID: id, Kind: kind, Label: p.Label, Hash: dn.HashToken(secret), ExpiresAt: exp, UsesLeft: uses, CreatedBy: c.Caller.User, CreatedAt: now}
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		if _, err := m.requireHub(r); err != nil {
			return err
		}
		return r.TokenPut(tok)
	})
	if err != nil {
		return nil, err
	}
	return api.NodeTokenCreateResult{ID: id, Token: secret, Kind: string(kind), Label: p.Label, ExpiresAt: exp, UsesLeft: uses}, nil
}

func (m *Module) tokenList(c module.TypedCall[api.Empty]) (any, error) {
	var out []api.NodeTokenInfo
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		list, err := r.TokenList()
		if err != nil {
			return err
		}
		for _, t := range list {
			out = append(out, api.NodeTokenInfo{ID: t.ID, Kind: string(t.Kind), Label: t.Label, ExpiresAt: t.ExpiresAt, UsesLeft: t.UsesLeft, CreatedBy: t.CreatedBy, CreatedAt: t.CreatedAt, RevokedAt: t.RevokedAt})
		}
		return nil
	})
	return api.NodeTokenListResult{Tokens: out}, err
}

func (m *Module) tokenRevoke(c module.TypedCall[api.NodeTokenRevokeParams]) (any, error) {
	p := c.Params
	now := m.now()
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		tok, ok, err := r.TokenGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.node.token_not_found", map[string]string{"token": fmt.Sprint(p.ID)}, "token %s not found", p.ID)
		}
		if tok.RevokedAt > 0 {
			return nil
		}
		tok.RevokedAt = now
		return r.TokenPut(tok)
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}
