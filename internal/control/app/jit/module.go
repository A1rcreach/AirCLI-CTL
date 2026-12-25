// Package jit implements time-bounded Just-In-Time privilege escalation
// grants and automatic expiry revocation.
package jit

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	djit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/jit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Repo is the persistence view owned by the JIT module.
type Repo = port.JITRepo

// Escalator applies or revokes a temporary host privilege grant on a node.
type Escalator interface {
	GrantSudo(ctx context.Context, nodeID, hostUser string, ttlSeconds int) error
	RevokeSudo(ctx context.Context, nodeID, hostUser string) error
}

// Module manages time-bounded JIT escalation grants.
type Module struct {
	Env       module.Env
	Store     port.UnitOfWork[Repo]
	Escalator Escalator
	// RequireNode rejects a node id that names neither this host nor a known
	// directory node. A nil RequireNode fails closed.
	RequireNode func(ctx context.Context, nodeID string) error
	mu          sync.Mutex
}

func (m *Module) Name() string { return "jit" }

func (m *Module) Ops() []module.OpDef {
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	explicit := api.OpMeta{Mode: api.ModeAuthorized, ExplicitOnly: true}
	reqRes := module.Named(module.Node, func(p *api.JITGrantRequestParams) string { return p.NodeID })
	listRes := module.Named(module.Node, func(p *api.JITGrantListParams) string { return p.NodeID })
	revokeRes := module.TypedResourceLoader(func(ctx context.Context, _ module.Caller, p *api.JITGrantRevokeParams) (module.Resource, error) {
		id := p.ID
		if id == "" || m.Store == nil {
			return module.KindResource(module.Node), nil
		}
		var g djit.Grant
		var ok bool
		if err := m.Store.Read(ctx, func(r Repo) error {
			var err error
			g, ok, err = r.JITGrantGet(id)
			return err
		}); err != nil {
			return module.Resource{}, err
		}
		if !ok {
			return module.KindResource(module.Node), nil
		}
		return module.OwnedResource(module.Node, g.NodeID, g.Account), nil
	})
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpJITGrantRequest, Meta: explicit, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: reqRes}, m.opRequest),
		module.Typed(module.OpDef{Op: api.OpJITGrantRevoke, Meta: explicit, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: revokeRes}, m.opRevoke),
		module.Typed(module.OpDef{Op: api.OpJITGrantList, Meta: auth, Effect: module.Read, Resource: listRes}, m.opList),
	}
}

// Run ticks every 10s to revoke expired JIT grants.
func (m *Module) Run(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = m.SweepExpired(ctx)
		}
	}
}

// RequestGrant validates, persists, and activates a temporary JIT grant.
// Access is serialized with RevokeGrant/SweepExpired so overlapping grants on
// the same (nodeID, hostUser) never tear down each other's sudoers drop-in.
func (m *Module) RequestGrant(ctx context.Context, nodeID, account, hostUser, reason string, ttlSeconds int) (djit.Grant, error) {
	if nodeID == "" || account == "" || hostUser == "" {
		return djit.Grant{}, fault.User(fault.Invalid, "err.detail.node.node_id_account_host_user_required", nil, "node_id, account, and host_user required")
	}
	ttl, err := djit.ValidateTTL(ttlSeconds)
	if err != nil {
		return djit.Grant{}, err
	}
	if m.RequireNode == nil {
		return djit.Grant{}, fault.User(fault.Unsupported, "err.detail.unsupported", nil, "node directory unavailable for JIT grant")
	}
	if err := m.RequireNode(ctx, nodeID); err != nil {
		return djit.Grant{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Escalator == nil {
		return djit.Grant{}, fault.User(fault.Unsupported, "err.detail.unsupported", nil, "JIT privilege escalator unavailable")
	}
	now := m.Env.Clock.Now().Unix()
	g := djit.Grant{
		ID:         m.Env.IDs.New(),
		NodeID:     nodeID,
		Account:    account,
		HostUser:   hostUser,
		Reason:     reason,
		State:      djit.StateActive,
		TTLSeconds: ttl,
		GrantedAt:  now,
		ExpiresAt:  now + int64(ttl),
	}
	hasOther, err := m.hasOtherActiveLocked(ctx, nodeID, hostUser, "")
	if err != nil {
		return djit.Grant{}, err
	}
	if !hasOther {
		if err := m.Escalator.GrantSudo(ctx, nodeID, hostUser, ttl); err != nil {
			return djit.Grant{}, err
		}
	}
	if err := m.Store.Write(ctx, func(r Repo) error { return r.JITGrantPut(g) }); err != nil {
		if !hasOther {
			_ = m.Escalator.RevokeSudo(context.WithoutCancel(ctx), nodeID, hostUser)
		}
		return djit.Grant{}, err
	}
	return g, nil
}

func (m *Module) hasOtherActiveLocked(ctx context.Context, nodeID, hostUser, excludeID string) (bool, error) {
	var list []djit.Grant
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		list, err = r.JITGrantList(nodeID)
		return err
	}); err != nil {
		return false, err
	}
	for _, item := range list {
		if item.ID != excludeID && item.State == djit.StateActive && item.HostUser == hostUser {
			return true, nil
		}
	}
	return false, nil
}

// RevokeGrant immediately revokes an active grant, removing the host sudoers
// drop-in only when no other active grant holds it for (nodeID, hostUser).
func (m *Module) RevokeGrant(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var g djit.Grant
	if err := m.Store.Read(ctx, func(r Repo) error {
		var ok bool
		var err error
		g, ok, err = r.JITGrantGet(id)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.access.jit_grant_not_found", map[string]string{"grant": fmt.Sprint(id)}, "jit grant %s not found", id)
		}
		return nil
	}); err != nil {
		return err
	}
	if g.State != djit.StateActive {
		return nil
	}
	hasOther, err := m.hasOtherActiveLocked(ctx, g.NodeID, g.HostUser, g.ID)
	if err != nil {
		return err
	}
	if !hasOther && m.Escalator != nil {
		if err := m.Escalator.RevokeSudo(ctx, g.NodeID, g.HostUser); err != nil {
			return err
		}
	}
	now := m.Env.Clock.Now().Unix()
	return m.Store.Write(context.WithoutCancel(ctx), func(r Repo) error {
		g.State = djit.StateRevoked
		g.RevokedAt = now
		return r.JITGrantPut(g)
	})
}

// SweepExpired revokes every active grant whose ExpiresAt <= now.
func (m *Module) SweepExpired(ctx context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.Env.Clock.Now().Unix()
	var expired []djit.Grant
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		expired, err = r.JITGrantExpired(now)
		return err
	}); err != nil {
		return 0, err
	}
	count := 0
	for _, g := range expired {
		hasOther, err := m.hasOtherActiveLocked(ctx, g.NodeID, g.HostUser, g.ID)
		if err != nil {
			continue
		}
		if !hasOther && m.Escalator != nil {
			if err := m.Escalator.RevokeSudo(ctx, g.NodeID, g.HostUser); err != nil {
				continue
			}
		}
		if err := m.Store.Write(context.WithoutCancel(ctx), func(r Repo) error {
			g.State = djit.StateExpired
			g.RevokedAt = now
			return r.JITGrantPut(g)
		}); err == nil {
			count++
		}
	}
	return count, nil
}

// RevokeOnDisconnect revokes all active grants for (nodeID, account) when a
// JIT terminal WebSocket disconnects.
func (m *Module) RevokeOnDisconnect(ctx context.Context, nodeID, account string) error {
	var list []djit.Grant
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		list, err = r.JITGrantList(nodeID)
		return err
	}); err != nil {
		return err
	}
	for _, g := range list {
		if g.State == djit.StateActive && g.Account == account {
			_ = m.RevokeGrant(ctx, g.ID)
		}
	}
	return nil
}

func toGrantInfo(g djit.Grant) api.JITGrantInfo {
	return api.JITGrantInfo{
		ID: g.ID, NodeID: g.NodeID, Account: g.Account, HostUser: g.HostUser,
		Reason: g.Reason, State: string(g.State), TTLSeconds: g.TTLSeconds,
		GrantedAt: g.GrantedAt, ExpiresAt: g.ExpiresAt, RevokedAt: g.RevokedAt,
	}
}

func (m *Module) opRequest(c module.TypedCall[api.JITGrantRequestParams]) (any, error) {
	p := c.Params
	g, err := m.RequestGrant(c.Ctx, p.NodeID, c.Caller.User, p.HostUser, p.Reason, p.TTLSeconds)
	if err != nil {
		return nil, err
	}
	return toGrantInfo(g), nil
}

func (m *Module) opRevoke(c module.TypedCall[api.JITGrantRevokeParams]) (any, error) {
	p := c.Params
	if err := m.RevokeGrant(c.Ctx, p.ID); err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

func (m *Module) opList(c module.TypedCall[api.JITGrantListParams]) (any, error) {
	p := c.Params
	var list []djit.Grant
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		list, err = r.JITGrantList(p.NodeID)
		return err
	}); err != nil {
		return nil, err
	}
	out := make([]api.JITGrantInfo, 0, len(list))
	for _, g := range list {
		out = append(out, toGrantInfo(g))
	}
	return out, nil
}
