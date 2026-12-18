// Package jit implements time-bounded Just-In-Time privilege escalation
// grants and automatic expiry revocation.
package jit

import (
	"context"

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
}

// RequestGrant validates, persists, and activates a temporary JIT grant.
func (m *Module) RequestGrant(ctx context.Context, nodeID, account, hostUser, reason string, ttlSeconds int) (djit.Grant, error) {
	if nodeID == "" || account == "" || hostUser == "" {
		return djit.Grant{}, fault.New(fault.Invalid, "node_id, account, and host_user required")
	}
	ttl, err := djit.ValidateTTL(ttlSeconds)
	if err != nil {
		return djit.Grant{}, err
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
	if m.Escalator != nil {
		if err := m.Escalator.GrantSudo(ctx, nodeID, hostUser, ttl); err != nil {
			return djit.Grant{}, err
		}
	}
	if err := m.Store.Write(ctx, func(r Repo) error { return r.JITGrantPut(g) }); err != nil {
		if m.Escalator != nil {
			_ = m.Escalator.RevokeSudo(context.WithoutCancel(ctx), nodeID, hostUser)
		}
		return djit.Grant{}, err
	}
	return g, nil
}

// RevokeGrant immediately revokes an active grant.
func (m *Module) RevokeGrant(ctx context.Context, id string) error {
	var g djit.Grant
	if err := m.Store.Read(ctx, func(r Repo) error {
		var ok bool
		var err error
		g, ok, err = r.JITGrantGet(id)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "jit grant %s not found", id)
		}
		return nil
	}); err != nil {
		return err
	}
	if g.State != djit.StateActive {
		return nil
	}
	if m.Escalator != nil {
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
		if m.Escalator != nil {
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
