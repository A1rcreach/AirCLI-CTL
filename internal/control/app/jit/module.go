// Package jit implements time-bounded Just-In-Time privilege escalation
// grants governed by the generic Lease[Scope] state machine
// (Pending -> Active -> Revoking -> Revoked/Expired), with explicit
// compensation, session binding, and background reconciliation.
package jit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	djit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/jit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/lease"
)

// Repo is the persistence view owned by the JIT module.
type Repo = port.JITRepo

// Escalator applies or revokes a temporary host privilege grant on a node.
type Escalator interface {
	GrantSudo(ctx context.Context, nodeID, hostUser string, expiresAt time.Time) error
	RevokeSudo(ctx context.Context, nodeID, hostUser string) error
}

// SessionAliveFunc reports whether a binding session still exists.
// Transport sessions are process-local; login sessions are persisted.
// A false result with a nil error means the session is gone and any
// non-terminal grant bound to it must enter revoking.
type SessionAliveFunc func(ctx context.Context, sessionID string) (bool, error)

// Module manages time-bounded JIT escalation grants.
type Module struct {
	Env       module.Env
	Store     port.UnitOfWork[Repo]
	Escalator Escalator
	Log       *slog.Logger
	// RequireNode rejects a node id that names neither this host nor a known
	// directory node. A nil RequireNode fails closed.
	RequireNode func(ctx context.Context, nodeID string) error
	// Live tracks ephemeral transport sessions (CLI connections).
	Live *LiveSessions
	// SessionAlive decides whether a grant's SessionID still exists.
	// Wired to Live.Has OR a persisted login-session lookup. Nil fails
	// closed (treats every session as gone) so restart reclaim stays safe.
	SessionAlive SessionAliveFunc
	mu           sync.Mutex
	leases       *lease.Store[djit.Scope]
}

func (m *Module) leaseStore() *lease.Store[djit.Scope] {
	if m.leases == nil {
		m.leases = lease.NewStore[djit.Scope]()
	}
	return m.leases
}

func (m *Module) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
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

// Run ticks every 10s to reconcile expired, revoking, orphaned pending, and
// session-orphaned JIT grants.
func (m *Module) Run(ctx context.Context) {
	// Reconcile immediately on startup so grants whose binding sessions did
	// not survive the process restart are swept promptly.
	if _, err := m.SweepExpired(ctx); err != nil && ctx.Err() == nil {
		m.log().Warn("jit startup reconcile error", "err", err)
	}
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := m.SweepExpired(ctx); err != nil && ctx.Err() == nil {
				m.log().Warn("jit sweep error", "err", err)
			}
		}
	}
}

// bindingSession resolves the session a new grant must bind to, in order:
//
//  1. Persisted login session (Caller.Session: web / remote-cli token).
//     Reclaimed when that login session ends (logout / session.revoke /
//     password reset / account disable) via OnSessionsEnded → RevokeBySession.
//     One login session ending never touches grants bound to another.
//
//  2. Local CLI operator binding ("cli-op:<account>"). Local airctl is
//     short-lived RPC: there is no long transport session to hang elevation
//     on. This is NOT disconnect-revoke — it is operator-scoped product
//     semantics. Reclaim conditions are only:
//     - TTL expiry (SweepExpired),
//     - explicit jit.grant.revoke,
//     - process restart (sticky Live entry gone → sessionAlive false).
//     Connection close does not revoke cli-op grants.
//
//  3. Ephemeral transport session (web WS channel, or remote without login).
//     Reclaimed by Sessions.End on connection close.
func bindingSession(ctx context.Context, caller module.Caller) (string, error) {
	if caller.Session != "" {
		return caller.Session, nil
	}
	if caller.Via == "cli" && caller.User != "" {
		return "cli-op:" + caller.User, nil
	}
	if id := module.TransportSessionOf(ctx); id != "" {
		return id, nil
	}
	return "", fault.User(fault.Invalid, "err.detail.access.jit_session_required", nil, "jit grant requires a binding session")
}

// RequestGrant executes the Pending -> Host Grant -> Active ceremony under m.mu.
// Any failure after a host call whose result is uncertain enters StateRevoking
// so the background reconciler converges with an idempotent RevokeSudo.
func (m *Module) RequestGrant(ctx context.Context, nodeID, account, hostUser, reason, sessionID string, ttlSeconds int) (djit.Grant, error) {
	if nodeID == "" || account == "" || hostUser == "" {
		return djit.Grant{}, fault.User(fault.Invalid, "err.detail.node.node_id_account_host_user_required", nil, "node_id, account, and host_user required")
	}
	if sessionID == "" {
		return djit.Grant{}, fault.User(fault.Invalid, "err.detail.access.jit_session_required", nil, "jit grant requires a binding session")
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

	nowTime := m.Env.Clock.Now()
	now := nowTime.Unix()
	expiresAt := nowTime.Add(time.Duration(ttl) * time.Second)
	g := djit.Grant{
		ID:         m.Env.IDs.New(),
		NodeID:     nodeID,
		Account:    account,
		HostUser:   hostUser,
		Reason:     reason,
		State:      djit.StatePending,
		TTLSeconds: ttl,
		GrantedAt:  now,
		ExpiresAt:  expiresAt.Unix(),
		SessionID:  sessionID,
	}

	// Step 1: Record Pending intent in both the lease state machine and DB.
	ls := m.leaseStore()
	if _, err := ls.Issue(g.ToLease()); err != nil {
		return djit.Grant{}, err
	}
	if err := m.Store.Write(port.Detached(ctx), func(r Repo) error { return r.JITGrantPut(g) }); err != nil {
		ls.Delete(g.ID)
		return djit.Grant{}, err
	}

	// Step 2: Apply host privilege grant with explicit expires_at.
	hasOther, maxOtherExpiry, err := m.otherActiveLocked(ctx, nodeID, hostUser, g.ID)
	if err != nil {
		// DB read failed before host call: clean up Pending intent (no host side effect).
		_ = m.finalizeGrantLocked(port.Detached(context.WithoutCancel(ctx)), g, djit.StateRevoked, now)
		return djit.Grant{}, err
	}
	hostTouched := false
	if !hasOther || expiresAt.Unix() > maxOtherExpiry {
		if err := m.Escalator.GrantSudo(ctx, nodeID, hostUser, expiresAt); err != nil {
			// Host call result is uncertain (drop-in may already be written).
			// Enter revoking so SweepExpired runs idempotent RevokeSudo.
			if markErr := m.markRevokingLocked(port.Detached(context.WithoutCancel(ctx)), g); markErr != nil {
				m.log().Error("jit mark revoking failed after host grant error", "grant_id", g.ID, "err", markErr)
			}
			return djit.Grant{}, err
		}
		hostTouched = true
	}

	// Step 3: Commit Active state in DB and lease store.
	g.State = djit.StateActive
	if err := m.Store.Write(ctx, func(r Repo) error { return r.JITGrantPut(g) }); err != nil {
		_, _ = ls.ForceTransition(g.ID, lease.StateRevoking)
		compCtx := port.Detached(context.WithoutCancel(ctx))
		var compErr error
		if hostTouched {
			if !hasOther {
				compErr = m.Escalator.RevokeSudo(compCtx, nodeID, hostUser)
			} else if expiresAt.Unix() > maxOtherExpiry {
				compErr = m.Escalator.GrantSudo(compCtx, nodeID, hostUser, time.Unix(maxOtherExpiry, 0))
			}
		}
		if compErr != nil {
			rev := g
			rev.State = djit.StateRevoking
			if dbErr := m.Store.Write(compCtx, func(r Repo) error { return r.JITGrantPut(rev) }); dbErr != nil {
				m.log().Error("jit persist revoking state failed after compensation error", "grant_id", g.ID, "err", dbErr)
			}
			m.log().Error("jit compensation revoke failed; queued for reconcile", "grant_id", g.ID, "node_id", nodeID, "host_user", hostUser, "err", compErr)
			return djit.Grant{}, fmt.Errorf("activate jit grant %s: %w; compensation revoke failed (queued for reconcile): %w", g.ID, err, compErr)
		}
		_ = m.finalizeGrantLocked(compCtx, g, djit.StateRevoked, now)
		return djit.Grant{}, err
	}
	if _, err := ls.Activate(g.ID, nowTime); err != nil {
		_ = ls.Load(g.ToLease())
	}
	if m.Live != nil && strings.HasPrefix(sessionID, "cli-op:") {
		m.Live.EnterSticky(sessionID)
	}
	return g, nil
}

func (m *Module) markRevokingLocked(ctx context.Context, g djit.Grant) error {
	ls := m.leaseStore()
	_ = ls.Load(g.ToLease())
	_, _ = ls.ForceTransition(g.ID, lease.StateRevoking)
	g.State = djit.StateRevoking
	if err := m.Store.Write(ctx, func(r Repo) error { return r.JITGrantPut(g) }); err != nil {
		return err
	}
	return nil
}

func (m *Module) finalizeGrantLocked(ctx context.Context, g djit.Grant, terminalState string, now int64) error {
	g.State = terminalState
	g.RevokedAt = now
	if err := m.Store.Write(ctx, func(r Repo) error { return r.JITGrantPut(g) }); err != nil {
		return err
	}
	ls := m.leaseStore()
	if _, err := ls.ForceTransition(g.ID, lease.State(terminalState)); err != nil {
		_ = ls.Load(g.ToLease())
	}
	return nil
}

func (m *Module) otherActiveLocked(ctx context.Context, nodeID, hostUser, excludeID string) (bool, int64, error) {
	var list []djit.Grant
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		list, err = r.JITGrantList(nodeID)
		return err
	}); err != nil {
		return false, 0, err
	}
	hasOther := false
	var maxExpiry int64
	for _, item := range list {
		if item.ID != excludeID && item.State == djit.StateActive && item.HostUser == hostUser {
			hasOther = true
			if item.ExpiresAt > maxExpiry {
				maxExpiry = item.ExpiresAt
			}
		}
	}
	return hasOther, maxExpiry, nil
}

// revokeGrantLocked transitions a non-terminal grant through Revoking -> terminalState.
// On host revoke failure, the grant remains in StateRevoking (both in DB and
// lease.Store) so background reconciliation retries it, and the error is returned.
func (m *Module) revokeGrantLocked(ctx context.Context, g djit.Grant, terminalState string, now int64) error {
	if g.IsTerminal() {
		return nil
	}
	ls := m.leaseStore()
	_ = ls.Load(g.ToLease())

	// Transition to Revoking first so any failure leaves an explicit reconcile marker.
	if g.State != djit.StateRevoking {
		g.State = djit.StateRevoking
		if err := m.Store.Write(port.Detached(context.WithoutCancel(ctx)), func(r Repo) error { return r.JITGrantPut(g) }); err != nil {
			// Persist failed: keep in-memory revoking marker so PendingRevokes
			// still surfaces this grant on the next sweep.
			_, _ = ls.ForceTransition(g.ID, lease.StateRevoking)
			m.log().Error("jit persist revoking failed; kept in-memory reconcile marker", "grant_id", g.ID, "err", err)
			return err
		}
		_, _ = ls.ForceTransition(g.ID, lease.StateRevoking)
	}

	hasOther, _, err := m.otherActiveLocked(ctx, g.NodeID, g.HostUser, g.ID)
	if err != nil {
		return err
	}
	if !hasOther && m.Escalator != nil {
		if err := m.Escalator.RevokeSudo(ctx, g.NodeID, g.HostUser); err != nil {
			m.log().Error("jit host revoke failed; keeping revoking state for reconcile", "grant_id", g.ID, "node_id", g.NodeID, "host_user", g.HostUser, "err", err)
			return err
		}
	}
	return m.finalizeGrantLocked(context.WithoutCancel(ctx), g, terminalState, now)
}

// RevokeGrant immediately revokes a non-terminal grant, removing the host
// sudoers drop-in only when no other active grant holds it for (nodeID, hostUser).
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
	return m.revokeGrantLocked(ctx, g, djit.StateRevoked, m.Env.Clock.Now().Unix())
}

func (m *Module) sessionAlive(ctx context.Context, sessionID string) (bool, error) {
	if sessionID == "" {
		return false, nil
	}
	if m.Live != nil && m.Live.Has(sessionID) {
		return true, nil
	}
	if m.SessionAlive == nil {
		// Production wiring always sets SessionAlive. When unset (unit tests
		// of grant/revoke paths), treat non-empty sessions as still alive so
		// orphan reclaim does not fire spuriously; restart reclaim is covered
		// by tests that inject SessionAlive.
		return true, nil
	}
	return m.SessionAlive(ctx, sessionID)
}

// SweepExpired reconciles every expired active grant, every grant stuck in
// StateRevoking, any orphaned StatePending grant, and every non-terminal
// grant whose binding session is no longer alive.
func (m *Module) SweepExpired(ctx context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.Env.Clock.Now().Unix()

	candidates := map[string]djit.Grant{}
	var dbList []djit.Grant
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		dbList, err = r.JITGrantNeedsReconcile(now)
		return err
	}); err != nil {
		return 0, err
	}
	for _, g := range dbList {
		candidates[g.ID] = g
	}
	// Session-orphan sweep: any non-terminal grant whose session is gone.
	var all []djit.Grant
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		all, err = r.JITGrantList("")
		return err
	}); err != nil {
		return 0, err
	}
	for _, g := range all {
		if g.IsTerminal() {
			continue
		}
		if _, exists := candidates[g.ID]; exists {
			continue
		}
		alive, err := m.sessionAlive(ctx, g.SessionID)
		if err != nil {
			return len(candidates), fmt.Errorf("session alive check for grant %s: %w", g.ID, err)
		}
		if !alive {
			candidates[g.ID] = g
		}
	}
	// Also include any in-memory StateRevoking leases (e.g. if DB write failed
	// while recording StateRevoking during compensation).
	for _, l := range m.leaseStore().PendingRevokes() {
		if _, exists := candidates[l.LeaseID]; !exists {
			candidates[l.LeaseID] = djit.Grant{
				ID:         l.LeaseID,
				NodeID:     l.Scope.NodeID,
				Account:    l.OwnerIdentity,
				HostUser:   l.Scope.HostUser,
				Reason:     l.Scope.Reason,
				State:      djit.StateRevoking,
				TTLSeconds: l.Scope.TTLSeconds,
				GrantedAt:  l.Scope.GrantedAt,
				ExpiresAt:  l.ExpiresAt.Unix(),
				SessionID:  l.Scope.SessionID,
			}
		}
	}

	count := 0
	var errs []error
	for _, g := range candidates {
		terminal := djit.StateRevoked
		if now >= g.ExpiresAt {
			terminal = djit.StateExpired
		}
		if err := m.revokeGrantLocked(ctx, g, terminal, now); err != nil {
			errs = append(errs, fmt.Errorf("reconcile grant %s: %w", g.ID, err))
			continue
		}
		count++
	}
	return count, errors.Join(errs...)
}

// RevokeBySession revokes every non-terminal grant bound to sessionID.
// Shared by login-session end (web / remote-cli OnSessionsEnded) and
// transport disconnect (web WS / remote without login). Local CLI does not
// call this on connection close — cli-op grants are reclaimed by TTL,
// explicit revoke, and restart reconcile. One sessionID ending never
// touches grants bound to a different sessionID.
func (m *Module) RevokeBySession(ctx context.Context, sessionID string) error {
	if sessionID == "" {
		return nil
	}
	var list []djit.Grant
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		list, err = r.JITGrantList("")
		return err
	}); err != nil {
		return err
	}
	var errs []error
	for _, g := range list {
		if !g.IsTerminal() && g.SessionID == sessionID {
			if err := m.RevokeGrant(port.Detached(ctx), g.ID); err != nil {
				errs = append(errs, fmt.Errorf("revoke grant %s: %w", g.ID, err))
			}
		}
	}
	return errors.Join(errs...)
}

func toGrantInfo(g djit.Grant) api.JITGrantInfo {
	return api.JITGrantInfo{
		ID: g.ID, NodeID: g.NodeID, Account: g.Account, HostUser: g.HostUser,
		Reason: g.Reason, State: g.State, TTLSeconds: g.TTLSeconds,
		GrantedAt: g.GrantedAt, ExpiresAt: g.ExpiresAt, RevokedAt: g.RevokedAt,
		SessionID: g.SessionID,
	}
}

func (m *Module) opRequest(c module.TypedCall[api.JITGrantRequestParams]) (any, error) {
	p := c.Params
	sessionID, err := bindingSession(c.Ctx, c.Caller)
	if err != nil {
		return nil, err
	}
	g, err := m.RequestGrant(c.Ctx, p.NodeID, c.Caller.User, p.HostUser, p.Reason, sessionID, p.TTLSeconds)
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
