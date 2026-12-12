// Package identity answers "who is asking". It keeps the own account
// store, independent of host accounts, groups and uid rules: each account
// has a role (built-in admin/member or a custom role of app/policy), an
// optional bound host account, an argon2id password, an optional TOTP
// second factor and the failed-login lockout. Every entry point turns into
// the same kind of subject: the local CLI by the kernel uid bound to an
// account (root is always admin; an unbound uid is refused), the web and
// other token holders by a delegation session. Disabling or deleting an
// account revokes its sessions at once. It never decides access
// (app/authz does).
package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	did "github.com/A1rcreach/AirCLI-CTL/internal/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/oidc"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{
	Module:     "identity",
	Owns:       []string{"IdentityRepo", "OIDCRepo"},
	Requires:   []module.Name{"notify.inbox", "policy.roles", "settings.reader"},
	Provides:   []module.Name{"identity.resolver", "identity.members"},
	Subscribes: []string{"user", "role"},
}

// Repo is what the module persists: accounts, sessions and the OIDC
// provider's keys, clients and codes.
type Repo interface {
	port.IdentityRepo
	port.OIDCRepo
}

// Inbox counts a subject's unread notifications (for whoami).
type Inbox interface {
	Unread(ctx context.Context, s access.Subject, admin bool) int64
}

// Roles checks that a role can be assigned (app/policy).
type Roles interface {
	RoleExists(ctx context.Context, name string) error
}

// Delegation is the root-owned delegation setting: the host account the
// CTL service runs as (its uid is the only one whose connections may
// present tokens) and the session lifetime. The zero value disables
// delegation.
type Delegation struct {
	UID  uint32
	User string
	TTL  time.Duration
	// RemoteTTL is a remote CLI session's lifetime (0: no remote CLI).
	RemoteTTL time.Duration
}

// Enabled reports whether a delegate account is configured.
func (d Delegation) Enabled() bool { return d.User != "" }

// Module is the identity use-case module.
type Module struct {
	Env   module.Env
	Store port.UnitOfWork[Repo]
	// Hosts looks up a host account when one is bound (never used to
	// authenticate).
	Hosts      port.Directory
	Passwords  port.Passwords
	Inbox      Inbox
	Roles      Roles
	Delegation Delegation
	OIDC       OIDC
	// Sealer seals and unseals the OIDC signing keys.
	Sealer Sealer
	// KeyGen draws the OIDC signing key pairs.
	KeyGen port.SigningKeys
	// Settings are the run-time settings (key grace, login lockout).
	Settings SettingReader

	keyMu sync.Mutex
	keys  map[string]oidc.Key // unsealed signing keys by id, memory only
}

// viaRe is the channel a delegated request names: "web" or
// "web:plugin:<id>".
var viaRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,15}(:[a-z0-9][a-z0-9._-]{0,31}){0,2}$`)

// rootSubject is uid 0 on a local connection: always admin.
func rootSubject(p access.Peer) access.Subject {
	return access.Subject{UID: p.UID, PID: p.PID, User: access.Root, Role: access.RoleAdmin, Host: access.Root}
}

func subjectOf(a port.Account) access.Subject {
	return access.Subject{UID: a.HostUID, User: a.User, Role: a.Role, Host: a.HostUser}
}

// Resolve maps a kernel peer to a subject: root, the CTL service's own
// connection, or the enabled account bound to the uid. Any other uid is
// refused.
func (m *Module) Resolve(ctx context.Context, p access.Peer) (access.Subject, error) {
	if p.Link == access.RemoteCLI {
		return access.Subject{UID: p.UID, PID: p.PID, User: access.RemoteCLI}, nil
	}
	if p.Link != "" {
		return access.Subject{UID: p.UID, PID: p.PID}, fault.New(fault.Denied, "unknown link %q", p.Link)
	}
	if p.UID == 0 {
		return rootSubject(p), nil
	}
	if m.Delegation.Enabled() && p.UID == m.Delegation.UID {
		return access.Subject{UID: p.UID, PID: p.PID, User: access.CTLService, Host: m.Delegation.User}, nil
	}
	var a port.Account
	err := m.Store.Read(ctx, func(r Repo) error { var err error; a, err = r.AccountByHostUID(p.UID); return err })
	if err != nil {
		return access.Subject{UID: p.UID, PID: p.PID}, fmt.Errorf("uid %d is not bound to an account: %w", p.UID, err)
	}
	if a.Disabled {
		return access.Subject{UID: p.UID, PID: p.PID}, fault.New(fault.Denied, "account %s is disabled", a.User)
	}
	s := subjectOf(a)
	s.UID, s.PID = p.UID, p.PID
	return s, nil
}

// Lookup resolves a subject by account name (policy.explain --subject).
func (m *Module) Lookup(ctx context.Context, name string) (access.Subject, error) {
	if name == access.Root {
		return rootSubject(access.Peer{}), nil
	}
	if err := validate.UserName(name, "account"); err != nil {
		return access.Subject{}, err
	}
	var a port.Account
	if err := m.Store.Read(ctx, func(r Repo) error { var err error; a, err = r.Account(name); return err }); err != nil {
		return access.Subject{}, fault.New(fault.NotFound, "account %s does not exist", name)
	}
	return subjectOf(a), nil
}

// Members lists the enabled accounts holding a role (notification
// audiences "admins" and "role:<name>").
func (m *Module) Members(ctx context.Context, role string) ([]string, error) {
	var out []string
	err := m.Store.Read(ctx, func(r Repo) error {
		as, err := r.ListAccounts()
		for _, a := range as {
			if a.Role == role && !a.Disabled {
				out = append(out, a.User)
			}
		}
		return err
	})
	return out, err
}

// IsDelegate reports whether a connection's subject may sign accounts in
// and present their tokens: the CTL service's own connection or one the
// remote CLI listener admitted.
func (m *Module) IsDelegate(s access.Subject) bool {
	if s.Internal != "" || s.Delegate != "" {
		return false
	}
	return (s.User == access.CTLService && m.Delegation.Enabled()) || (s.User == access.RemoteCLI && m.Delegation.RemoteTTL > 0)
}

// usable loads an account that may act through a session: it exists and
// is enabled.
func (m *Module) usable(ctx context.Context, name string) (port.Account, error) {
	var a port.Account
	err := m.Store.Read(ctx, func(r Repo) error { var err error; a, err = r.Account(name); return err })
	if err != nil || a.Disabled {
		return a, fault.New(fault.Denied, "%s cannot sign in", name)
	}
	return a, nil
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Represent turns a request carrying a token into the account's subject:
// only the CTL service's connection may present a token; it must be a
// live session or a valid OIDC access token of an enabled account. The result is
// authorized exactly as that account on the CLI.
func (m *Module) Represent(ctx context.Context, delegate access.Subject, token, via string) (access.Subject, error) {
	if !m.IsDelegate(delegate) {
		return delegate, fault.New(fault.Denied, "only the CTL service may present a session token")
	}
	if !viaRe.MatchString(via) {
		return delegate, fault.New(fault.Invalid, "a delegated request must name its channel (via)")
	}
	a, err := m.bearer(ctx, token)
	if err != nil {
		return delegate, err
	}
	s := subjectOf(a)
	s.UID, s.PID = delegate.UID, delegate.PID
	s.Delegate = delegate.User
	s.Via = via
	return s, nil
}

// bearer resolves a presented token: an OIDC access token (a JWT) or a
// delegation session token.
func (m *Module) bearer(ctx context.Context, token string) (port.Account, error) {
	if oidc.IsJWT(token) {
		return m.representJWT(ctx, token)
	}
	var sess port.Session
	err := m.Store.Read(ctx, func(r Repo) error { var err error; sess, err = r.Session(tokenHash(token)); return err })
	if err != nil || sess.ExpiresAt <= m.Env.Now().Unix() {
		return port.Account{}, fault.New(fault.Denied, "the session is not valid (expired, signed out or revoked)")
	}
	return m.usable(ctx, sess.User)
}

// On observes events: a deleted host account is unbound from its
// account; a deleted custom role leaves its holders with the member role.
func (m *Module) On(ctx context.Context, e event.Event) {
	switch e.Kind {
	case "user.deleted", "role.deleted":
	default:
		return
	}
	_ = m.Store.Write(ctx, func(r Repo) error {
		as, err := r.ListAccounts()
		if err != nil {
			return err
		}
		for _, a := range as {
			switch {
			case e.Kind == "user.deleted" && a.HostUser == e.Subject:
				a.HostUser, a.HostUID = "", 0
			case e.Kind == "role.deleted" && a.Role == e.Subject:
				a.Role = access.RoleMember
			default:
				continue
			}
			a.UpdatedAt = m.Env.Now().Unix()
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
	grace, err := m.keyGrace(ctx)
	if err != nil {
		return err
	}
	if err := m.Store.Write(ctx, func(r Repo) error {
		if _, err := r.PruneSessions(now); err != nil {
			return err
		}
		_, err := r.PruneOIDC(now, grace)
		return err
	}); err != nil {
		return err
	}
	if m.OIDC.Issuer == "" {
		return nil
	}
	m.keyMu.Lock()
	defer m.keyMu.Unlock()
	if err := m.ensureKeys(ctx); err != nil {
		return fmt.Errorf("oidc signing keys: %w", err)
	}
	return nil
}

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	user := func(_ context.Context, _ access.Subject, params any) (access.Resource, error) {
		p := params.(*api.PasswdParams)
		return access.Resource{Kind: access.Account, Name: p.User, Owner: p.User}, nil
	}
	totpUser := func(_ context.Context, _ access.Subject, params any) (access.Resource, error) {
		p := params.(*api.TOTPDisableParams)
		return access.Resource{Kind: access.Account, Name: p.User, Owner: p.User}, nil
	}
	local := module.Local
	ops := []module.OpDef{
		{Op: api.OpIdentityWhoami, Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: m.whoami},
		{Op: api.OpIdentityLogin, Class: access.PublicRead, Effect: local, Confirm: module.ConfirmClick, Resource: module.NoResource, Handler: m.login},
		{Op: api.OpIdentityLogout, Class: access.PublicRead, Effect: local, Confirm: module.ConfirmClick, Resource: module.NoResource, Handler: m.logout},
		{Op: api.OpIdentityPasswd, Class: access.SelfOrAdmin, Effect: local, Confirm: module.ConfirmClick, Resource: user, Handler: m.passwd},
		// begin/confirm act only on the caller's own account
		{Op: api.OpIdentityTOTPBegin, Class: access.PublicRead, Effect: local, Confirm: module.ConfirmClick, Resource: module.NoResource, Handler: m.totpBegin},
		{Op: api.OpIdentityTOTPConfirm, Class: access.PublicRead, Effect: local, Confirm: module.ConfirmClick, Resource: module.NoResource, Handler: m.totpConfirm},
		{Op: api.OpIdentityTOTPDisable, Class: access.SelfOrAdmin, Effect: local, Confirm: module.ConfirmClick, Resource: totpUser, Handler: m.totpDisable},
	}
	return append(append(ops, m.accountOps()...), m.oidcOps()...)
}

func (m *Module) whoami(c *module.Call) (any, error) {
	r := api.WhoamiResult{UID: c.Subject.UID, User: c.Subject.User, Role: c.Subject.Role, Host: c.Subject.Host,
		Delegate: c.Subject.Delegate, Via: c.Subject.Via}
	r.Unread = m.Inbox.Unread(c.Ctx, c.Subject, c.Grant.Full())
	return r, nil
}

// login checks a password (and the TOTP code when the account has a
// second factor) and issues a delegation token. Only the CTL service's
// own connection may log users in. Failed attempts count towards the
// lockout (domain/identity: MaxFailures in a row lock for LockFor); a
// locked account is refused even with the right password, and the
// answer never says which factor was wrong.
func (m *Module) login(c *module.Call) (any, error) {
	if !m.IsDelegate(c.Subject) {
		return nil, fault.New(fault.Denied, "only the CTL service account may log users in")
	}
	p := c.Params.(*api.LoginParams)
	bad := fault.New(fault.Denied, "wrong user name, password or code")
	if validate.UserName(p.User, "account") != nil {
		return nil, bad
	}
	a, err := m.usable(c.Ctx, p.User)
	if err != nil || a.Hash == "" {
		return nil, bad
	}
	now := m.Env.Now()
	at := did.Attempts{Failures: a.Failures, LockedUntil: a.LockedUntil}
	if at.Locked(now) {
		return nil, fault.New(fault.Denied, "account %s is locked after repeated failed logins until %s", p.User, time.Unix(a.LockedUntil, 0).UTC().Format(time.RFC3339))
	}
	ok := m.Passwords.Verify(a.Hash, p.Password)
	step := a.TOTPLastStep
	if ok && a.TOTPSecret != nil {
		step, ok = did.Verify(a.TOTPSecret, p.TOTP, now, a.TOTPLastStep)
	}
	if !ok {
		at = at.Fail(now)
		a.Failures, a.LockedUntil = at.Failures, at.LockedUntil
		if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.PutAccount(a) }); err != nil {
			return nil, err
		}
		return nil, bad
	}
	a.Failures, a.LockedUntil, a.TOTPLastStep = 0, 0, step
	token := m.Env.IDs.Token()
	ttl := m.Delegation.TTL
	if c.Subject.User == access.RemoteCLI {
		ttl = m.Delegation.RemoteTTL
	}
	s := port.Session{TokenSHA256: tokenHash(token), User: p.User, CreatedAt: now.Unix(), ExpiresAt: now.Unix() + int64(ttl/time.Second)}
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		if err := r.PutAccount(a); err != nil {
			return err
		}
		return r.AddSession(s)
	}); err != nil {
		return nil, err
	}
	return api.LoginResult{User: p.User, Token: token, ExpiresAt: s.ExpiresAt}, nil
}

// TOTPIssuer names airctl in authenticator apps.
const TOTPIssuer = "airctl"

// ownAccount loads the caller's own account (a password must be set first).
func (m *Module) ownAccount(c *module.Call) (port.Account, error) {
	var a port.Account
	err := m.Store.Read(c.Ctx, func(r Repo) error { var err error; a, err = r.Account(c.Subject.User); return err })
	if errors.Is(err, fault.NotFound) {
		return a, fault.New(fault.Conflict, "%s is not an account of the account store", c.Subject.User)
	}
	return a, err
}

// totpBegin draws a new secret and keeps it pending until a first code
// proves the authenticator has it; an active second factor stays in force
// until then.
func (m *Module) totpBegin(c *module.Call) (any, error) {
	a, err := m.ownAccount(c)
	if err != nil {
		return nil, err
	}
	if a.Hash == "" {
		return nil, fault.New(fault.Conflict, "%s has no password: set one first (identity passwd)", a.User)
	}
	raw, err := hex.DecodeString(m.Env.IDs.Token())
	if err != nil || len(raw) < did.SecretBytes {
		return nil, fmt.Errorf("token source: want at least %d random bytes", did.SecretBytes)
	}
	a.TOTPPending = raw[:did.SecretBytes]
	a.UpdatedAt = m.Env.Now().Unix()
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.PutAccount(a) }); err != nil {
		return nil, err
	}
	return api.TOTPBeginResult{User: a.User, Secret: did.EncodeSecret(a.TOTPPending), URI: did.URI(TOTPIssuer, a.User, a.TOTPPending)}, nil
}

// totpConfirm binds the pending secret after verifying one code with it.
func (m *Module) totpConfirm(c *module.Call) (any, error) {
	p := c.Params.(*api.TOTPCodeParams)
	a, err := m.ownAccount(c)
	if err != nil {
		return nil, err
	}
	if a.TOTPPending == nil {
		return nil, fault.New(fault.Conflict, "no second factor is being bound (identity totp begin first)")
	}
	step, ok := did.Verify(a.TOTPPending, p.Code, m.Env.Now(), 0)
	if !ok {
		return nil, fault.New(fault.Invalid, "the code does not match the new secret")
	}
	a.TOTPSecret, a.TOTPPending, a.TOTPLastStep = a.TOTPPending, nil, step
	a.UpdatedAt = m.Env.Now().Unix()
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.PutAccount(a) }); err != nil {
		return nil, err
	}
	return api.OpResult{Message: "second factor bound to " + a.User}, nil
}

// totpDisable removes the second factor: on one's own account with a
// valid code; an administrator may remove anyone's (lost device).
func (m *Module) totpDisable(c *module.Call) (any, error) {
	p := c.Params.(*api.TOTPDisableParams)
	var a port.Account
	err := m.Store.Read(c.Ctx, func(r Repo) error { var err error; a, err = r.Account(p.User); return err })
	if errors.Is(err, fault.NotFound) {
		return nil, fault.New(fault.NotFound, "account %s does not exist", p.User)
	}
	if err != nil {
		return nil, err
	}
	if a.TOTPSecret == nil && a.TOTPPending == nil {
		return nil, fault.New(fault.Conflict, "%s has no second factor", p.User)
	}
	if !c.Grant.Full() && a.TOTPSecret != nil {
		if _, ok := did.Verify(a.TOTPSecret, p.Code, m.Env.Now(), a.TOTPLastStep); !ok {
			return nil, fault.New(fault.Invalid, "a current code is required to remove your second factor")
		}
	}
	a.TOTPSecret, a.TOTPPending, a.TOTPLastStep = nil, nil, 0
	a.UpdatedAt = m.Env.Now().Unix()
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.PutAccount(a) }); err != nil {
		return nil, err
	}
	return api.OpResult{Message: "second factor removed from " + a.User}, nil
}

func (m *Module) logout(c *module.Call) (any, error) {
	if !m.IsDelegate(c.Subject) {
		return nil, fault.New(fault.Denied, "only the CTL service account may end sessions")
	}
	p := c.Params.(*api.LogoutParams)
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.DeleteSession(tokenHash(p.Token)) }); err != nil {
		return nil, err
	}
	return api.OpResult{Message: "signed out"}, nil
}

// MinPassword is the shortest accepted password.
const MinPassword = 12

// passwd sets an account's password (argon2id). Every session of the
// account ends: a changed password signs out everywhere; a lockout is
// lifted.
func (m *Module) passwd(c *module.Call) (any, error) {
	p := c.Params.(*api.PasswdParams)
	if err := validate.UserName(p.User, "account"); err != nil {
		return nil, err
	}
	if len(p.Password) < MinPassword || len(p.Password) > 1024 {
		return nil, fault.New(fault.Invalid, "the password must have %d..1024 characters", MinPassword)
	}
	hash, err := m.Passwords.Hash(p.Password)
	if err != nil {
		return nil, err
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		a, err := r.Account(p.User)
		if errors.Is(err, fault.NotFound) {
			return fault.New(fault.NotFound, "account %s does not exist", p.User)
		}
		if err != nil {
			return err
		}
		a.Hash, a.Failures, a.LockedUntil, a.UpdatedAt = hash, 0, 0, m.Env.Now().Unix()
		if err := r.PutAccount(a); err != nil {
			return err
		}
		_, err = r.DeleteSessionsOf(p.User)
		return err
	}); err != nil {
		return nil, err
	}
	return api.OpResult{Message: "password set for " + p.User}, nil
}
