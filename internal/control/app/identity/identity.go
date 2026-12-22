// Package identity answers "who is asking". It keeps the own account
// store, independent of host accounts, groups and uid rules: each account
// has a role (built-in admin/user or a custom role of app/policy), an
// optional bound host account, an argon2id password, an optional TOTP
// second factor and the failed-login lockout. Every entry point turns into
// the same kind of subject: the local CLI by the kernel uid bound to an
// account (root is always admin; an unbound uid is refused), the web and
// other token holders by a delegation session. Disabling or deleting an
// account revokes its sessions at once. It never decides access
// (control/app/authz does).
package identity

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Repo is what the module persists: accounts, sessions, and scoped API tokens.
type Repo interface {
	port.IdentityRepo
	// Current is the versions in effect of roles (an assignment answers
	// what it changes).
	Current(roles []string) ([]policy.Version, error)
}

// Inbox counts a subject's unread notifications (for whoami).
type Inbox interface {
	Unread(ctx context.Context, s module.Caller, admin bool) int64
}

// Roles checks that a role can be assigned and says what replacing one
// set of rules with another changes (app/policy).
type Roles interface {
	RoleExists(ctx context.Context, name string) error
	Change(have, want []policy.Rule, accounts int64) api.RoleChange
}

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
	Env   module.Env
	Store port.UnitOfWork[Repo]
	// Hosts looks up a host account when one is bound (never used to
	// authenticate).
	Hosts     port.Directory
	Passwords port.Passwords
	Inbox     Inbox
	Roles     Roles
	Sessions  Sessions
	// ServiceUID is the control service's own host uid (never bound).
	ServiceUID uint32
	// Sealer seals TOTP secrets under the CTL master key.
	Sealer port.Sealer
	// Values are the run-time settings (lockout rule), read at every use.
	Values SettingReader

	// Decoy is a password hash a login without an account (or a password)
	// verifies against, made once at the service's start (composition
	// root) so that every failed login costs the same password check.
	Decoy string
}

// The real reasons of a failed login: recorded in the audit result
// (reason_code), never told to the caller.
const (
	LoginNoAccount   = "login-no-account" // unknown, disabled or without a password
	LoginBadPassword = "login-bad-password"
	LoginBadCode     = "login-bad-code"
	LoginLocked      = "login-locked"
)

// loginRefused is the one answer of every failed login: it does not tell
// a wrong password from a wrong code, an unknown, disabled or
// passwordless account, or a locked one.
var loginRefused = fault.User(fault.Denied, "err.detail.identity.sign_refused_wrong_user_name_password", nil, "sign-in refused: wrong user name, password or code, or the account is locked for now")

// Channels an entry names on the callers it resolves.
const (
	ViaCLI    = "cli"        // ctl.sock
	ViaRemote = "remote-cli" // the remote CLI listener
	ViaWeb    = "web"        // the web console (or "web:plugin:<id>")
)

// viaRe is the channel a web request names: "web" or "web:plugin:<id>".
var viaRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,15}(:[a-z0-9][a-z0-9._-]{0,31}){0,2}$`)

// RootCaller is uid 0 on the local socket: root is not an account and
// always holds the admin role.
func RootCaller() module.Caller {
	return module.Caller{UID: 0, User: did.Root, Roles: []string{policy.RoleAdmin}, Host: did.Root, Via: ViaCLI}
}

func callerOf(a port.Account, roles []string) module.Caller {
	return module.Caller{UID: a.HostUID, User: a.User, Roles: roles, Host: a.HostUser}
}

// account reads an account and its roles in one transaction.
func (m *Module) account(ctx context.Context, get func(r Repo) (port.Account, error)) (port.Account, []string, error) {
	var a port.Account
	var roles []string
	err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		if a, err = get(r); err != nil {
			return err
		}
		roles, err = r.RolesOf(a.User)
		return err
	})
	return a, roles, err
}

// ResolveUID resolves a local socket peer: uid 0 is root; any other uid
// must be bound to an enabled account, or the connection is refused.
func (m *Module) ResolveUID(ctx context.Context, uid uint32) (module.Caller, error) {
	if uid == 0 {
		return RootCaller(), nil
	}
	a, roles, err := m.account(ctx, func(r Repo) (port.Account, error) { return r.AccountByHostUID(uid) })
	switch {
	case errors.Is(err, fault.NotFound):
		return module.Caller{}, fault.User(fault.Denied, "err.detail.identity.uid_bound_account", map[string]string{"uid": fmt.Sprint(uid)}, "uid %d is not bound to an account", uid)
	case err != nil:
		return module.Caller{}, err
	case a.Disabled:
		return module.Caller{}, fault.User(fault.Denied, "err.detail.identity.account_disabled", map[string]string{"name": fmt.Sprint(a.User)}, "account %s is disabled", a.User)
	}
	c := callerOf(a, roles)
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
	a, roles, err := m.account(ctx, func(r Repo) (port.Account, error) { return r.Account(name) })
	if err != nil {
		return module.Caller{}, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "account", "name": fmt.Sprint(name)}, "account %s does not exist", name)
	}
	return callerOf(a, roles), nil
}

// Members lists the enabled accounts holding a role.
func (m *Module) Members(ctx context.Context, role string) ([]string, error) {
	var out []string
	err := m.Store.Read(ctx, func(r Repo) error {
		users, err := r.RoleHolders(role)
		if err != nil {
			return err
		}
		for _, u := range users {
			a, err := r.Account(u)
			if err != nil {
				return err
			}
			if !a.Disabled {
				out = append(out, u)
			}
		}
		return nil
	})
	return out, err
}

func (m *Module) usable(ctx context.Context, name string) (port.Account, error) {
	var a port.Account
	err := m.Store.Read(ctx, func(r Repo) error { var err error; a, err = r.Account(name); return err })
	if err != nil || a.Disabled {
		return a, fault.User(fault.Denied, "err.detail.identity.cannot_sign_in", map[string]string{"name": fmt.Sprint(name)}, "%s cannot sign in", name)
	}
	return a, nil
}

// tokenHash is how a session token is stored: its sha256, hex.
func tokenHash(token string) string {
	return sha256hex.Sum([]byte(token))
}

// Bearer resolves a session token or Scoped API Token (actl_...) an entry
// received (web cookie, remote CLI session, Bearer header) into the
// caller of its account, on the channel via, presented by delegate.
func (m *Module) Bearer(ctx context.Context, token, delegate, via string) (module.Caller, error) {
	if !viaRe.MatchString(via) {
		return module.Caller{}, fault.User(fault.Invalid, "err.detail.identity.request_name_channel_via", nil, "a request must name its channel (via)")
	}
	if strings.HasPrefix(token, apiTokenPrefix) {
		return m.bearerAPIToken(ctx, token, delegate, via)
	}
	a, session, roles, err := m.sessionWithRoles(ctx, token)
	if err != nil {
		return module.Caller{}, err
	}
	c := callerOf(a, roles)
	c.Delegate, c.Via, c.Session = delegate, via, session
	return c, nil
}

// SessionTouch is how often a session's last request is recorded: at
// most one write per session in this interval.
const SessionTouch = time.Minute

// sessionWithRoles resolves a session token, its account, and its roles
// in one read transaction, recording LastSeenAt when SessionTouch elapsed.
func (m *Module) sessionWithRoles(ctx context.Context, token string) (port.Account, string, []string, error) {
	var sess port.Session
	var a port.Account
	var roles []string
	h := tokenHash(token)
	now := m.Env.Now().Unix()
	var sessErr, accErr error
	err := m.Store.Read(ctx, func(r Repo) error {
		sess, sessErr = r.Session(h)
		if sessErr != nil || sess.ExpiresAt <= now {
			return nil
		}
		a, accErr = r.Account(sess.User)
		if accErr != nil || a.Disabled {
			return nil
		}
		roles, accErr = r.RolesOf(a.User)
		return accErr
	})
	if err != nil {
		return port.Account{}, "", nil, err
	}
	if sessErr != nil || sess.ExpiresAt <= now {
		return port.Account{}, "", nil, fault.User(fault.Denied, "err.detail.identity.session_valid_expired_signed_out_revoked", nil, "the session is not valid (expired, signed out or revoked)")
	}
	if accErr != nil {
		return port.Account{}, "", nil, accErr
	}
	if a.Disabled {
		return port.Account{}, "", nil, fault.User(fault.Denied, "err.detail.identity.account_disabled", map[string]string{"name": fmt.Sprint(a.User)}, "account %s is disabled", a.User)
	}
	if now-sess.LastSeenAt >= int64(SessionTouch/time.Second) {
		if err := m.Store.Write(ctx, func(r Repo) error { return r.TouchSession(h, now) }); err != nil {
			return a, "", nil, err
		}
	}
	return a, sess.ID, roles, nil
}

// HostUserDeleted unbinds the accounts bound to a deleted host user
// (control/app/account, when it commits the deletion; idempotent).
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

// Sweep (at startup, after recovery) deletes expired sessions and
// authorization codes and the signing keys whose grace is over, and, when
// the provider is on, creates the signing key of every algorithm that has
// none so the JWK set lists all of them from the first request.
func (m *Module) Sweep(ctx context.Context) error {
	now := m.Env.Now().Unix()
	return m.Store.Write(ctx, func(r Repo) error {
		_, err := r.PruneSessions(now)
		return err
	})
}

// Ops is the module's operation table.
// Name is the module name.
func (m *Module) Name() string { return "identity" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	user := func(_ context.Context, _ module.Caller, params any) (policy.Resource, error) {
		p := params.(*api.PasswdParams)
		return policy.Resource{Kind: policy.Account, Name: p.Account, Owner: p.Account}, nil
	}
	totpUser := func(_ context.Context, _ module.Caller, params any) (policy.Resource, error) {
		p := params.(*api.TOTPDisableParams)
		return policy.Resource{Kind: policy.Account, Name: p.Account, Owner: p.Account}, nil
	}
	local := module.Write
	ops := []module.OpDef{
		{Op: api.OpIdentityWhoami, Class: policy.Self, Effect: module.Read, Resource: module.NoResource, Handler: m.whoami},
		{Op: api.OpIdentityLogin, Class: policy.Anonymous, Effect: local, Confirm: api.ConfirmStandard, Resource: module.NoResource, Handler: m.login},
		{Op: api.OpIdentityLogout, Class: policy.Anonymous, Effect: local, Confirm: api.ConfirmStandard, Resource: module.NoResource, Handler: m.logout},
		{Op: api.OpIdentityPasswd, Class: policy.OwnerOrAdmin, Effect: local, Confirm: api.ConfirmStandard, Resource: user, Handler: m.passwd},
		// begin/confirm act only on the caller's own account
		{Op: api.OpIdentityTOTPBegin, Class: policy.Self, Effect: local, Confirm: api.ConfirmStandard, Resource: module.NoResource, Handler: m.totpBegin},
		{Op: api.OpIdentityTOTPConfirm, Class: policy.Self, Effect: local, Confirm: api.ConfirmStandard, Resource: module.NoResource, Handler: m.totpConfirm},
		{Op: api.OpIdentityTOTPDisable, Class: policy.OwnerOrAdmin, Effect: local, Confirm: api.ConfirmStandard, Resource: totpUser, Handler: m.totpDisable},
	}
	return append(append(append(ops, m.accountOps()...), m.sessionOps()...), m.tokenOps()...)
}

func (m *Module) whoami(c *module.Call) (any, error) {
	r := api.WhoamiResult{UID: c.Caller.UID, Account: c.Caller.User, Roles: c.Caller.Roles, Host: c.Caller.Host,
		Delegate: c.Caller.Delegate, Via: c.Caller.Via}
	r.Unread = m.Inbox.Unread(c.Ctx, c.Caller, c.Caller.Subject().Admin())
	return r, nil
}

// login checks a password (and the TOTP code when the account has a
// second factor) and issues a session token. Only the entries (the web
// console and the remote CLI listener) sign accounts in, before any
// account is known. Failed attempts count towards the
// lockout (the settings identity.login.max_failures and
// identity.login.lock_seconds, read at each failure); a
// locked account is refused even with the right password. Every failure
// gets the one answer loginRefused after the same password check (a decoy
// hash when there is no account); the real reason goes to the audit
// result only (fault.WithReason).
func (m *Module) login(c *module.Call) (any, error) {
	if c.Caller.User != "" || (c.Caller.Via != ViaRemote && !strings.HasPrefix(c.Caller.Via, ViaWeb)) {
		return nil, fault.User(fault.Denied, "err.detail.identity.web_console_remote_cli_entry_sign", nil, "only the web console and the remote CLI entry sign accounts in")
	}
	p := c.Params.(*api.LoginParams)
	var a port.Account
	err := did.ValidName(p.Account, "account")
	if err == nil {
		a, err = m.usable(c.Ctx, p.Account)
	}
	if err != nil || a.Hash == "" {
		// the same password check a real account costs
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
		// Re-read inside the write transaction to prevent concurrent login
		// attempts from overwriting lockout counters or concurrent account edits.
		err = m.Store.Write(c.Ctx, func(r Repo) error {
			cur, err := r.Account(p.Account)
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
		cur, err := r.Account(p.Account)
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

// totpBinding is where an account's TOTP secrets are sealed: the bound
// and the pending one alike (port.SealedColumns).
func totpBinding(user string) port.Binding {
	return port.Binding{Table: "identity_accounts", Row: user, Purpose: "totp"}
}

// openTOTP opens a sealed TOTP secret of the account.
func (m *Module) openTOTP(user string, sealed []byte) ([]byte, error) {
	secret, err := m.Sealer.Open(totpBinding(user), sealed)
	if err != nil {
		return nil, fault.User(fault.ServiceFailed, "err.detail.identity.open_totp_secret", map[string]string{"account": user}, "open the TOTP secret of %s: %v", user, err)
	}
	return secret, nil
}

// lockout is the lockout rule as the settings say now.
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

// ownAccount loads the caller's own account (a password must be set first).
func (m *Module) ownAccount(c *module.Call) (port.Account, error) {
	var a port.Account
	err := m.Store.Read(c.Ctx, func(r Repo) error { var err error; a, err = r.Account(c.Caller.User); return err })
	if errors.Is(err, fault.NotFound) {
		return a, fault.User(fault.Conflict, "err.detail.identity.account_account_store", map[string]string{"name": fmt.Sprint(c.Caller.User)}, "%s is not an account of the account store", c.Caller.User)
	}
	return a, err
}

// totpBegin draws a new secret and keeps it pending (sealed) until a
// first code proves the authenticator has it; an active second factor
// stays in force until then. The plain secret leaves only in this answer.
func (m *Module) totpBegin(c *module.Call) (any, error) {
	a, err := m.ownAccount(c)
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

// totpConfirm binds the pending secret after verifying one code with it.
func (m *Module) totpConfirm(c *module.Call) (any, error) {
	p := c.Params.(*api.TOTPCodeParams)
	a, err := m.ownAccount(c)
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
	// the same binding holds the bound and the pending secret: the sealed
	// value moves as is
	a.TOTPSecret, a.TOTPPending, a.TOTPLastStep = a.TOTPPending, nil, step
	a.UpdatedAt = m.Env.Now().Unix()
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.PutAccount(a) }); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.totp_bound", "user", a.User)}, nil
}

// totpDisable removes the second factor: on one's own account with a
// valid code; an administrator may remove anyone's (lost device).
func (m *Module) totpDisable(c *module.Call) (any, error) {
	p := c.Params.(*api.TOTPDisableParams)
	var a port.Account
	err := m.Store.Read(c.Ctx, func(r Repo) error { var err error; a, err = r.Account(p.Account); return err })
	if errors.Is(err, fault.NotFound) {
		return nil, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "account", "name": fmt.Sprint(p.Account)}, "account %s does not exist", p.Account)
	}
	if err != nil {
		return nil, err
	}
	if a.TOTPSecret == nil && a.TOTPPending == nil {
		return nil, fault.User(fault.Conflict, "err.detail.identity.has_no_second_factor", map[string]string{"name": fmt.Sprint(p.Account)}, "%s has no second factor", p.Account)
	}
	if !c.Grant.Full() && a.TOTPSecret != nil {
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

func (m *Module) logout(c *module.Call) (any, error) {
	if c.Caller.Via != ViaRemote && !strings.HasPrefix(c.Caller.Via, ViaWeb) {
		return nil, fault.User(fault.Denied, "err.detail.identity.web_console_remote_cli_entry_end", nil, "only the web console and the remote CLI entry end sessions")
	}
	p := c.Params.(*api.LogoutParams)
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.DeleteSession(tokenHash(p.Token)) }); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.signed_out")}, nil
}

// MinPassword is the shortest accepted password.
const MinPassword = 12

// passwd sets an account's password (argon2id). Every session of the
// account ends: a changed password signs out everywhere; a lockout is
// lifted.
func (m *Module) passwd(c *module.Call) (any, error) {
	p := c.Params.(*api.PasswdParams)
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
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		a, err := r.Account(p.Account)
		if errors.Is(err, fault.NotFound) {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "account", "name": fmt.Sprint(p.Account)}, "account %s does not exist", p.Account)
		}
		if err != nil {
			return err
		}
		a.Hash, a.Failures, a.LockedUntil, a.UpdatedAt = hash, 0, 0, m.Env.Now().Unix()
		if err := r.PutAccount(a); err != nil {
			return err
		}
		_, err = r.DeleteSessionsOf(p.Account)
		return err
	}); err != nil {
		return nil, err
	}
	return api.OpResult{Text: api.Result("result.identity.password_set", "account", p.Account)}, nil
}
