// Package identity answers "who is asking". It owns the account directory,
// groups, account attributes, login sessions, and scoped API tokens.
// It never writes or interprets access_grants (owned by control/app/policy)
// and never decides authorization (owned by control/app/authz).
package identity

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Repo is the identity module's persistence view: accounts, groups, attributes,
// sessions, and scoped API tokens.
type Repo = port.IdentityRepo

// Inbox counts a subject's unread notifications (for whoami).
type Inbox interface {
	Unread(ctx context.Context, s module.Caller, roles []string, admin bool) int64
}

// SummaryFunc queries the PDP for a caller's active role names and admin status.
type SummaryFunc func(ctx context.Context, caller module.Caller) (roles []string, admin bool, err error)

// RoleAssignmentsFunc reads account -> role names from policy for account.list.
type RoleAssignmentsFunc func(ctx context.Context) (map[string][]string, error)

// Sessions are the lifetimes of the sessions the entries open: the web
// console's and the remote CLI's (0: no remote CLI).
type Sessions struct {
	TTL       time.Duration
	RemoteTTL time.Duration
}

// SettingReader reads runtime identity settings (lockout thresholds).
type SettingReader interface {
	Int(ctx context.Context, k ds.Key) (int64, error)
}

// Module is the identity use-case module.
type Module struct {
	Env         module.Env
	Store       port.UnitOfWork[Repo]
	Hosts       port.Directory
	Passwords   port.Passwords
	Inbox       Inbox
	Summary     SummaryFunc
	Assignments RoleAssignmentsFunc
	Sessions    Sessions
	ServiceUID  uint32
	Sealer      port.Sealer
	Values      SettingReader
	Decoy       string
	// OnSessionsEnded is invoked after login sessions are revoked (logout,
	// session.revoke, session.revoke_all, account disable) so session-bound
	// JIT grants are reclaimed. Nil skips the hook.
	OnSessionsEnded func(ctx context.Context, sessionIDs []string) error
	// OnAccountEnded is invoked after an account is disabled or deleted so
	// every JIT grant of that account, including operator bindings, is revoked.
	OnAccountEnded func(ctx context.Context, account string) error
	// OnTokenEnded is invoked after an API token is revoked so grants bound
	// to that token are reclaimed.
	OnTokenEnded func(ctx context.Context, tokenID string) error
}

// The real reasons of a failed login: recorded in the audit result
// (reason_code), never told to the caller.
const (
	LoginNoAccount   = "login-no-account" // unknown, disabled or without a password
	LoginBadPassword = "login-bad-password"
	LoginBadCode     = "login-bad-code"
	LoginLocked      = "login-locked"
)

var loginRefused = fault.User(fault.Denied, "err.detail.identity.sign_refused_wrong_user_name_password", nil, "sign-in refused: wrong user name, password or code, or the account is locked for now")

// Channels an entry names on the callers it resolves.
const (
	ViaCLI    = "cli"        // ctl.sock
	ViaRemote = "remote-cli" // the remote CLI listener
	ViaWeb    = "web"        // the web console (or "web:plugin:<id>")
)

var viaRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,15}(:[a-z0-9][a-z0-9._-]{0,31}){0,2}$`)

// RootCaller is uid 0 on the local socket: root is not an account.
func RootCaller() module.Caller {
	return module.Caller{UID: 0, User: did.Root, Host: did.Root, Via: ViaCLI}
}

func callerOf(a port.Account) module.Caller {
	return module.Caller{UID: a.HostUID, User: a.User, Host: a.HostUser}
}

func (m *Module) account(ctx context.Context, get func(r Repo) (port.Account, error)) (port.Account, error) {
	var a port.Account
	err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		a, err = get(r)
		return err
	})
	return a, err
}

// ResolveUID resolves a local socket peer: uid 0 is root; any other uid
// must be bound to an enabled account, or the connection is refused.
func (m *Module) ResolveUID(ctx context.Context, uid uint32) (module.Caller, error) {
	if uid == 0 {
		return RootCaller(), nil
	}
	a, err := m.account(ctx, func(r Repo) (port.Account, error) { return r.AccountByHostUID(uid) })
	switch {
	case errors.Is(err, fault.NotFound):
		return module.Caller{}, fault.User(fault.Denied, "err.detail.identity.uid_bound_account", map[string]string{"uid": fmt.Sprint(uid)}, "uid %d is not bound to an account", uid)
	case err != nil:
		return module.Caller{}, err
	case a.Disabled:
		return module.Caller{}, fault.User(fault.Denied, "err.detail.identity.account_disabled", map[string]string{"name": fmt.Sprint(a.User)}, "account %s is disabled", a.User)
	}
	c := callerOf(a)
	c.UID, c.Via = uid, ViaCLI
	return c, nil
}

// Lookup returns the caller of an account by name (root included).
func (m *Module) Lookup(ctx context.Context, name string) (module.Caller, error) {
	if name == did.Root {
		return RootCaller(), nil
	}
	if err := did.ValidName(name, "account"); err != nil {
		return module.Caller{}, err
	}
	a, err := m.account(ctx, func(r Repo) (port.Account, error) { return requireAccount(r, name) })
	if err != nil {
		return module.Caller{}, err
	}
	return callerOf(a), nil
}

func (m *Module) usable(ctx context.Context, name string) (port.Account, error) {
	var a port.Account
	err := m.Store.Read(ctx, func(r Repo) error { var err error; a, err = requireAccount(r, name); return err })
	if err != nil {
		if fault.KindOf(err) == fault.NotFound {
			return a, fault.User(fault.Denied, "err.detail.identity.cannot_sign_in", map[string]string{"name": fmt.Sprint(name)}, "%s cannot sign in", name)
		}
		return a, err
	}
	if a.Disabled {
		return a, fault.User(fault.Denied, "err.detail.identity.cannot_sign_in", map[string]string{"name": fmt.Sprint(name)}, "%s cannot sign in", name)
	}
	return a, nil
}

func tokenHash(token string) string {
	return sha256hex.Sum([]byte(token))
}

// Bearer resolves a session token or Scoped API Token (actl_...) into a Caller.
func (m *Module) Bearer(ctx context.Context, token, delegate, via string) (module.Caller, error) {
	if !viaRe.MatchString(via) {
		return module.Caller{}, fault.User(fault.Invalid, "err.detail.identity.request_name_channel_via", nil, "a request must name its channel (via)")
	}
	if strings.HasPrefix(token, apiTokenPrefix) {
		return m.bearerAPIToken(ctx, token, delegate, via)
	}
	a, session, err := m.sessionAccount(ctx, token)
	if err != nil {
		return module.Caller{}, err
	}
	c := callerOf(a)
	c.Delegate, c.Via, c.Session = delegate, via, session
	return c, nil
}

// SessionTouch is how often a session's last request is recorded.
const SessionTouch = time.Minute

func (m *Module) sessionAccount(ctx context.Context, token string) (port.Account, string, error) {
	var sess port.Session
	var a port.Account
	h := tokenHash(token)
	now := m.Env.Now().Unix()
	var sessErr, accErr error
	err := m.Store.Read(ctx, func(r Repo) error {
		sess, sessErr = r.Session(h)
		if sessErr != nil || sess.ExpiresAt <= now {
			return nil
		}
		a, accErr = requireAccount(r, sess.User)
		return nil
	})
	if err != nil {
		return port.Account{}, "", err
	}
	if sessErr != nil || sess.ExpiresAt <= now {
		return port.Account{}, "", fault.User(fault.Denied, "err.detail.identity.session_valid_expired_signed_out_revoked", nil, "the session is not valid (expired, signed out or revoked)")
	}
	if accErr != nil {
		return port.Account{}, "", accErr
	}
	if a.Disabled {
		return port.Account{}, "", fault.User(fault.Denied, "err.detail.identity.account_disabled", map[string]string{"name": fmt.Sprint(a.User)}, "account %s is disabled", a.User)
	}
	if now-sess.LastSeenAt >= int64(SessionTouch/time.Second) {
		if err := m.Store.Write(ctx, func(r Repo) error { return r.TouchSession(h, now) }); err != nil {
			return a, "", err
		}
	}
	return a, sess.ID, nil
}

// HostUserDeleted unbinds accounts bound to a deleted host user.
func (m *Module) HostUserDeleted(ctx context.Context, name string) error {
	return m.Store.Write(ctx, func(r Repo) error {
		as, err := r.ListAccounts()
		if err != nil {
			return err
		}
		for _, a := range as {
			if a.HostUser != name {
				continue
			}
			a.HostUser, a.HostUID, a.UpdatedAt = "", 0, m.Env.Now().Unix()
			if err := r.PutAccount(a); err != nil {
				return err
			}
		}
		return nil
	})
}

// Sweep deletes expired login sessions at startup.
func (m *Module) Sweep(ctx context.Context) error {
	now := m.Env.Now().Unix()
	return m.Store.Write(ctx, func(r Repo) error {
		_, err := r.PruneSessions(now)
		return err
	})
}

// Name is the module name.
func (m *Module) Name() string { return "identity" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	user := module.TypedResourceLoader(func(_ context.Context, _ module.Caller, p *api.PasswdParams) (module.Resource, error) {
		return module.OwnedResource(module.Account, p.Account, p.Account), nil
	})
	totpUser := module.TypedResourceLoader(func(_ context.Context, _ module.Caller, p *api.TOTPDisableParams) (module.Resource, error) {
		return module.OwnedResource(module.Account, p.Account, p.Account), nil
	})
	local := module.Write
	anon := api.OpMeta{Mode: api.ModeAnonymous}
	self := api.OpMeta{Mode: api.ModeSelf}
	owner := api.OpMeta{Mode: api.ModeAuthorized, OwnerRelation: true}
	ops := []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpIdentityWhoami, Meta: self, Effect: module.Read, Resource: module.NoResource}, m.whoami),
		module.Typed(module.OpDef{Op: api.OpIdentityLogin, Meta: anon, Effect: local, Confirm: api.ConfirmStandard, Resource: module.NoResource}, m.login),
		module.Typed(module.OpDef{Op: api.OpIdentityLogout, Meta: anon, Effect: local, Confirm: api.ConfirmStandard, Resource: module.NoResource}, m.logout),
		module.Typed(module.OpDef{Op: api.OpIdentityPasswd, Meta: owner, Effect: local, Confirm: api.ConfirmStandard, Resource: user}, m.passwd),
		module.Typed(module.OpDef{Op: api.OpIdentityTOTPBegin, Meta: self, Effect: local, Confirm: api.ConfirmStandard, Resource: module.NoResource}, m.totpBegin),
		module.Typed(module.OpDef{Op: api.OpIdentityTOTPConfirm, Meta: self, Effect: local, Confirm: api.ConfirmStandard, Resource: module.NoResource}, m.totpConfirm),
		module.Typed(module.OpDef{Op: api.OpIdentityTOTPDisable, Meta: owner, Effect: local, Confirm: api.ConfirmStandard, Resource: totpUser}, m.totpDisable),
	}
	return append(append(append(append(ops, m.accountOps()...), m.groupOps()...), m.sessionOps()...), m.tokenOps()...)
}

func (m *Module) whoami(c module.TypedCall[api.Empty]) (any, error) {
	var roles []string
	var admin bool
	if m.Summary != nil {
		roles, admin, _ = m.Summary(c.Ctx, c.Caller)
	}
	if roles == nil {
		roles = []string{}
	}
	r := api.WhoamiResult{UID: c.Caller.UID, Account: c.Caller.User, Roles: roles, Host: c.Caller.Host,
		Delegate: c.Caller.Delegate, Via: c.Caller.Via}
	if m.Inbox != nil {
		r.Unread = m.Inbox.Unread(c.Ctx, c.Caller, roles, admin)
	}
	return r, nil
}

func (m *Module) login(c module.TypedCall[api.LoginParams]) (any, error) {
	if c.Caller.User != "" || (c.Caller.Via != ViaRemote && !strings.HasPrefix(c.Caller.Via, ViaWeb)) {
		return nil, fault.User(fault.Denied, "err.detail.identity.web_console_remote_cli_entry_sign", nil, "only the web console and the remote CLI entry sign accounts in")
	}
	p := c.Params
	var a port.Account
	err := did.ValidName(p.Account, "account")
	if err == nil {
		a, err = m.usable(c.Ctx, p.Account)
	}
	if err != nil || a.Hash == "" {
		m.Passwords.Verify(m.Decoy, p.Password)
		return nil, fault.WithReason(loginRefused, LoginNoAccount)
	}
	now := m.Env.Now()
	at := did.Attempts{Failures: a.Failures, LockedUntil: a.LockedUntil}
	if at.Locked(now) {
		m.Passwords.Verify(a.Hash, p.Password)
		return nil, fault.WithReason(loginRefused, LoginLocked)
	}
	ok := m.Passwords.Verify(a.Hash, p.Password)
	reason := LoginBadPassword
	step := a.TOTPLastStep
	if ok && a.TOTPSecret != nil {
		secret, err := m.openTOTP(a.User, a.TOTPSecret)
		if err != nil {
			return nil, err
		}
		step, ok = did.Verify(secret, p.TOTP, now, a.TOTPLastStep)
		clear(secret)
		reason = LoginBadCode
	}
	if !ok {
		bad := fault.WithReason(loginRefused, reason)
		rule, err := m.lockout(c.Ctx)
		if err != nil {
			return nil, err
		}
		err = m.Store.Write(c.Ctx, func(r Repo) error {
			cur, err := requireAccount(r, p.Account)
			if err != nil {
				return err
			}
			curAt := did.Attempts{Failures: cur.Failures, LockedUntil: cur.LockedUntil}.Fail(now, rule)
			cur.Failures, cur.LockedUntil = curAt.Failures, curAt.LockedUntil
			if err := r.PutAccount(cur); err != nil {
				return err
			}
			return port.CommitWith(bad)
		})
		module.Crashpoint("ctl.login:after")
		return nil, err
	}
	token := m.Env.IDs.Token()
	ttl := m.Sessions.TTL
	if c.Caller.Via == ViaRemote {
		ttl = m.Sessions.RemoteTTL
	}
	if ttl <= 0 {
		return nil, fault.User(fault.Denied, "err.detail.identity.sessions_are_off_for", map[string]string{"value": fmt.Sprint(c.Caller.Via)}, "sessions are off for %s", c.Caller.Via)
	}
	s := port.Session{TokenSHA256: tokenHash(token), ID: m.Env.IDs.New(), User: p.Account, Via: c.Caller.Via, CreatedAt: now.Unix(), LastSeenAt: now.Unix(),
		ExpiresAt: now.Unix() + int64(ttl/time.Second)}
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		cur, err := requireAccount(r, p.Account)
		if err != nil {
			return err
		}
		if cur.Disabled {
			return fault.WithReason(loginRefused, LoginNoAccount)
		}
		if cur.TOTPSecret != nil && step <= cur.TOTPLastStep {
			return fault.WithReason(loginRefused, LoginBadCode)
		}
		cur.Failures, cur.LockedUntil, cur.TOTPLastStep = 0, 0, step
		if err := r.PutAccount(cur); err != nil {
			return err
		}
		return r.AddSession(s)
	}); err != nil {
		return nil, err
	}
	return api.LoginResult{Account: p.Account, Token: token, ExpiresAt: s.ExpiresAt}, nil
}

// TOTPIssuer names airctl in authenticator apps.
const TOTPIssuer = "airctl"

func totpBinding(user string) port.Binding {
	return port.Binding{Table: "identity_accounts", Row: user, Purpose: "totp"}
}

func (m *Module) openTOTP(user string, sealed []byte) ([]byte, error) {
	secret, err := m.Sealer.Open(totpBinding(user), sealed)
	if err != nil {
		return nil, fmt.Errorf("open the TOTP secret of %s: %w", user, err)
	}
	return secret, nil
}

func (m *Module) lockout(ctx context.Context) (did.Lockout, error) {
	n, err := m.Values.Int(ctx, LoginMaxFailures)
	if err != nil {
		return did.Lockout{}, err
	}
	s, err := m.Values.Int(ctx, LoginLockSeconds)
	if err != nil {
		return did.Lockout{}, err
	}
	return did.Lockout{MaxFailures: int(n), LockFor: time.Duration(s) * time.Second}, nil
}

func (m *Module) ownAccount(c *module.Call) (port.Account, error) {
	var a port.Account
	err := m.Store.Read(c.Ctx, func(r Repo) error { var err error; a, err = requireAccount(r, c.Caller.User); return err })
	if errors.Is(err, fault.NotFound) {
		return a, fault.User(fault.Conflict, "err.detail.identity.account_account_store", map[string]string{"name": fmt.Sprint(c.Caller.User)}, "%s is not an account of the account store", c.Caller.User)
	}
	return a, err
}

func (m *Module) totpBegin(c module.TypedCall[api.Empty]) (any, error) {
	a, err := m.ownAccount(c.Call)
	if err != nil {
		return nil, err
	}
	if a.Hash == "" {
		return nil, fault.User(fault.Conflict, "err.detail.identity.password_set_one_first_identity_passwd", map[string]string{"name": fmt.Sprint(a.User)}, "%s has no password: set one first (identity passwd)", a.User)
	}
	raw, err := hex.DecodeString(m.Env.IDs.Token())
	if err != nil || len(raw) < did.SecretBytes {
		return nil, fmt.Errorf("token source: want at least %d random bytes", did.SecretBytes)
	}
	secret := raw[:did.SecretBytes]
	defer clear(raw)
	if a.TOTPPending, err = m.Sealer.Seal(totpBinding(a.User), secret); err != nil {
		return nil, err
	}
	a.UpdatedAt = m.Env.Now().Unix()
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.PutAccount(a) }); err != nil {
		return nil, err
	}
	return api.TOTPBeginResult{Account: a.User, Secret: did.EncodeSecret(secret), URI: did.URI(TOTPIssuer, a.User, secret)}, nil
}

func (m *Module) totpConfirm(c module.TypedCall[api.TOTPCodeParams]) (any, error) {
	p := c.Params
	a, err := m.ownAccount(c.Call)
	if err != nil {
		return nil, err
	}
	if a.TOTPPending == nil {
		return nil, fault.User(fault.Conflict, "err.detail.identity.second_factor_bound_identity_totp_begin", nil, "no second factor is being bound (identity totp begin first)")
	}
	secret, err := m.openTOTP(a.User, a.TOTPPending)
	if err != nil {
		return nil, err
	}
	step, ok := did.Verify(secret, p.Code, m.Env.Now(), 0)
	clear(secret)
	if !ok {
		return nil, fault.User(fault.Invalid, "err.detail.identity.code_match_new_secret", nil, "the code does not match the new secret")
	}
	a.TOTPSecret, a.TOTPPending, a.TOTPLastStep = a.TOTPPending, nil, step
	a.UpdatedAt = m.Env.Now().Unix()
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.PutAccount(a) }); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.totp_bound", "user", a.User)}, nil
}

func (m *Module) totpDisable(c module.TypedCall[api.TOTPDisableParams]) (any, error) {
	p := c.Params
	var a port.Account
	err := m.Store.Read(c.Ctx, func(r Repo) error { var err error; a, err = requireAccount(r, p.Account); return err })
	if err != nil {
		return nil, err
	}
	if a.TOTPSecret == nil && a.TOTPPending == nil {
		return nil, fault.User(fault.Conflict, "err.detail.identity.has_no_second_factor", map[string]string{"name": fmt.Sprint(p.Account)}, "%s has no second factor", p.Account)
	}
	ownOnly := p.Account == c.Caller.User && (!c.Grant.Decision.Allow || c.Grant.Decision.ReasonCode == "owner")
	if ownOnly && a.TOTPSecret != nil {
		secret, err := m.openTOTP(a.User, a.TOTPSecret)
		if err != nil {
			return nil, err
		}
		_, ok := did.Verify(secret, p.Code, m.Env.Now(), a.TOTPLastStep)
		clear(secret)
		if !ok {
			return nil, fault.User(fault.Invalid, "err.detail.identity.current_code_required_remove_your_second", nil, "a current code is required to remove your second factor")
		}
	}
	a.TOTPSecret, a.TOTPPending, a.TOTPLastStep = nil, nil, 0
	a.UpdatedAt = m.Env.Now().Unix()
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.PutAccount(a) }); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.totp_removed", "user", a.User)}, nil
}

func (m *Module) notifySessionsEnded(ctx context.Context, sessionIDs []string) {
	if m.OnSessionsEnded == nil || len(sessionIDs) == 0 {
		return
	}
	if err := m.OnSessionsEnded(ctx, sessionIDs); err != nil {
		// Grants stay non-terminal. The login session is already gone, so
		// the periodic sweep reclaims them.
		slog.Error("jit revoke after login session end failed", "sessions", len(sessionIDs), "err", err)
	}
}

func (m *Module) logout(c module.TypedCall[api.LogoutParams]) (any, error) {
	if c.Caller.Via != ViaRemote && !strings.HasPrefix(c.Caller.Via, ViaWeb) {
		return nil, fault.User(fault.Denied, "err.detail.identity.web_console_remote_cli_entry_end", nil, "only the web console and the remote CLI entry end sessions")
	}
	p := c.Params
	var ended []string
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		sess, err := r.Session(tokenHash(p.Token))
		if err != nil {
			if fault.KindOf(err) == fault.NotFound {
				return nil
			}
			return err
		}
		ended = append(ended, sess.ID)
		return r.DeleteSession(tokenHash(p.Token))
	}); err != nil {
		return nil, err
	}
	m.notifySessionsEnded(port.Detached(c.Ctx), ended)
	return api.OpResult{Text: api.Result("result.identity.signed_out")}, nil
}

// MinPassword is the shortest accepted password.
const MinPassword = 12

func (m *Module) passwd(c module.TypedCall[api.PasswdParams]) (any, error) {
	p := c.Params
	if err := did.ValidName(p.Account, "account"); err != nil {
		return nil, err
	}
	if len(p.Password) < MinPassword || len(p.Password) > 1024 {
		return nil, fault.User(fault.Invalid, "err.detail.identity.password_1024_characters", map[string]string{"value": fmt.Sprint(MinPassword)}, "the password must have %d..1024 characters", MinPassword)
	}
	hash, err := m.Passwords.Hash(p.Password)
	if err != nil {
		return nil, err
	}
	var ended []string
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		a, err := requireAccount(r, p.Account)
		if err != nil {
			return err
		}
		a.Hash, a.Failures, a.LockedUntil, a.UpdatedAt = hash, 0, 0, m.Env.Now().Unix()
		if err := r.PutAccount(a); err != nil {
			return err
		}
		ss, err := r.ListSessions(p.Account)
		if err != nil {
			return err
		}
		for _, s := range ss {
			ended = append(ended, s.ID)
		}
		_, err = r.DeleteSessionsOf(p.Account)
		return err
	}); err != nil {
		return nil, err
	}
	m.notifySessionsEnded(port.Detached(c.Ctx), ended)
	return api.OpResult{Text: api.Result("result.identity.password_set", "account", p.Account)}, nil
}
