// Package identity answers "who is asking". It resolves kernel peer
// credentials (SO_PEERCRED) and user names into subjects, keeps the own
// account store of the web channel (argon2id password hashes, optional
// TOTP second factor, failed-login lockout, delegation sessions), issues
// delegation tokens bound to a user and an expiry (identity.login), and
// turns a delegated request of the CTL service into the logged-in user's
// subject. Host accounts stay the only source
// of user names: deleting or disabling an account revokes its sessions
// at once (it observes the account events). It never decides access
// (app/authz does); the admin lists stay with app/policy.
package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	did "github.com/A1rcreach/AirCLI-CTL/internal/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{
	Module:     "identity",
	Owns:       []string{"IdentityRepo"},
	Requires:   []module.Name{"notify.inbox"},
	Provides:   []module.Name{"identity.resolver"},
	Subscribes: []string{"user"},
}

// Repo is what the module persists: web passwords and sessions.
type Repo = port.IdentityRepo

// Inbox counts a subject's unread notifications (for whoami).
type Inbox interface {
	Unread(ctx context.Context, s access.Subject, admin bool) int64
}

// FirstHumanUID is the lowest uid of a human account; lower uids are
// system accounts and are never delegated.
const FirstHumanUID = 1000

// Delegation is the root-owned delegation setting: the account the CTL
// service runs as (the only one whose connections may present tokens),
// the group whose members may be delegated (the ops group) and the
// session lifetime. The zero value disables delegation.
type Delegation struct {
	User  string
	Group string
	TTL   time.Duration
}

// Enabled reports whether a delegate account is configured.
func (d Delegation) Enabled() bool { return d.User != "" }

// Module is the identity use-case module.
type Module struct {
	Env        module.Env
	Store      port.UnitOfWork[Repo]
	Directory  port.Directory
	Passwords  port.Passwords
	Inbox      Inbox
	Delegation Delegation
}

// viaRe is the channel a delegated request names: "web" or
// "web:plugin:<id>".
var viaRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,15}(:[a-z0-9][a-z0-9._-]{0,31}){0,2}$`)

// Resolve maps a peer to a subject using the account database. Unknown
// uids are rejected (root is always known).
func (m *Module) Resolve(_ context.Context, p access.Peer) (access.Subject, error) {
	s := access.Subject{UID: p.UID, GID: p.GID, PID: p.PID}
	if p.UID == 0 {
		s.User = "root"
	}
	u, err := m.Directory.UserByUID(p.UID)
	if err != nil {
		if p.UID != 0 {
			return s, fmt.Errorf("uid %d has no account: %w", p.UID, err)
		}
	} else {
		s.User = u.Name
	}
	groups, err := m.Directory.GroupsOf(s.User)
	if err != nil {
		return s, err
	}
	s.Groups = groups
	return s, nil
}

// Lookup resolves a subject by user name (policy.explain --subject).
func (m *Module) Lookup(ctx context.Context, name string) (access.Subject, error) {
	if err := validate.UserName(name, "user"); err != nil {
		return access.Subject{}, err
	}
	u, err := m.Directory.User(name)
	if err != nil {
		return access.Subject{}, fault.New(fault.NotFound, "user %s does not exist", name)
	}
	return m.Resolve(ctx, access.Peer{UID: u.UID, GID: u.GID})
}

// IsDelegate reports whether a connection's subject is the delegate account.
func (m *Module) IsDelegate(s access.Subject) bool {
	return m.Delegation.Enabled() && s.Internal == "" && s.Delegate == "" && s.UID != 0 && s.User == m.Delegation.User
}

// delegable checks that a user may act through the web: a human account
// (uid ≥ FirstHumanUID, login shell) in the delegation group; never root
// or a system account.
func (m *Module) delegable(ctx context.Context, name string) (access.Subject, error) {
	deny := fault.New(fault.Denied, "%s cannot sign in on the web", name)
	u, err := m.Directory.User(name)
	if err != nil || u.UID < FirstHumanUID || u.IsDisabled() {
		return access.Subject{}, deny
	}
	s, err := m.Resolve(ctx, access.Peer{UID: u.UID, GID: u.GID})
	if err != nil || !slices.Contains(s.Groups, m.Delegation.Group) {
		return access.Subject{}, deny
	}
	return s, nil
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Represent turns a delegated request into the logged-in user's subject:
// only the delegate account may present a token; the token must name a
// live session whose user is still delegable. The result is authorized
// exactly as that user on the CLI.
func (m *Module) Represent(ctx context.Context, delegate access.Subject, token, via string) (access.Subject, error) {
	if !m.IsDelegate(delegate) {
		return delegate, fault.New(fault.Denied, "only the CTL service account may present a delegation token")
	}
	if !viaRe.MatchString(via) {
		return delegate, fault.New(fault.Invalid, "a delegated request must name its channel (via)")
	}
	var sess port.Session
	err := m.Store.Read(ctx, func(r Repo) error { var err error; sess, err = r.Session(tokenHash(token)); return err })
	if err != nil || sess.ExpiresAt <= m.Env.Now().Unix() {
		return delegate, fault.New(fault.Denied, "the session is not valid (expired, signed out or revoked)")
	}
	s, err := m.delegable(ctx, sess.User)
	if err != nil {
		return delegate, err
	}
	s.PID = delegate.PID
	s.Delegate = delegate.User
	s.Via = via
	return s, nil
}

// On observes account events: deleting or disabling a host account
// revokes its sessions at once (and a deleted account's password).
func (m *Module) On(ctx context.Context, e event.Event) {
	switch e.Kind {
	case "user.deleted", event.Kind(api.OpUserDisable):
	default:
		return
	}
	_ = m.Store.Write(ctx, func(r Repo) error {
		if _, err := r.DeleteSessionsOf(e.Subject); err != nil {
			return err
		}
		if e.Kind == "user.deleted" {
			return r.DeleteAccount(e.Subject)
		}
		return nil
	})
}

// Sweep deletes expired sessions (scheduler sweep).
func (m *Module) Sweep(ctx context.Context) error {
	return m.Store.Write(ctx, func(r Repo) error { _, err := r.PruneSessions(m.Env.Now().Unix()); return err })
}

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	user := func(_ context.Context, _ access.Subject, params any) (access.Resource, error) {
		p := params.(*api.PasswdParams)
		return access.Resource{Kind: access.User, Name: p.User, Owner: p.User}, nil
	}
	totpUser := func(_ context.Context, _ access.Subject, params any) (access.Resource, error) {
		p := params.(*api.TOTPDisableParams)
		return access.Resource{Kind: access.User, Name: p.User, Owner: p.User}, nil
	}
	local := module.Local
	return []module.OpDef{
		{Op: api.OpIdentityWhoami, Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: m.whoami},
		{Op: api.OpIdentityLogin, Class: access.PublicRead, Effect: local, Confirm: module.ConfirmClick, Resource: module.NoResource, Handler: m.login},
		{Op: api.OpIdentityLogout, Class: access.PublicRead, Effect: local, Confirm: module.ConfirmClick, Resource: module.NoResource, Handler: m.logout},
		{Op: api.OpIdentityPasswd, Class: access.SelfOrAdmin, Effect: local, Confirm: module.ConfirmClick, Resource: user, Handler: m.passwd},
		// begin/confirm act only on the caller's own account
		{Op: api.OpIdentityTOTPBegin, Class: access.PublicRead, Effect: local, Confirm: module.ConfirmClick, Resource: module.NoResource, Handler: m.totpBegin},
		{Op: api.OpIdentityTOTPConfirm, Class: access.PublicRead, Effect: local, Confirm: module.ConfirmClick, Resource: module.NoResource, Handler: m.totpConfirm},
		{Op: api.OpIdentityTOTPDisable, Class: access.SelfOrAdmin, Effect: local, Confirm: module.ConfirmClick, Resource: totpUser, Handler: m.totpDisable},
	}
}

func (m *Module) whoami(c *module.Call) (any, error) {
	role := "anyone"
	if c.Grant.Full() {
		role = "admin"
	}
	r := api.WhoamiResult{UID: c.Subject.UID, User: c.Subject.User, Groups: c.Subject.Groups, Role: role,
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
	if validate.UserName(p.User, "user") != nil {
		return nil, bad
	}
	if _, err := m.delegable(c.Ctx, p.User); err != nil {
		return nil, bad
	}
	var a port.Account
	if err := m.Store.Read(c.Ctx, func(r Repo) error { var err error; a, err = r.Account(p.User); return err }); err != nil {
		if errors.Is(err, fault.NotFound) {
			return nil, bad
		}
		return nil, err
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
	s := port.Session{TokenSHA256: tokenHash(token), User: p.User, CreatedAt: now.Unix(), ExpiresAt: now.Unix() + int64(m.Delegation.TTL/time.Second)}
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
		return a, fault.New(fault.Conflict, "%s has no web password: set one first (identity passwd)", c.Subject.User)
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
		return nil, fault.New(fault.NotFound, "%s has no web account", p.User)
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

// MinPassword is the shortest accepted web password.
const MinPassword = 12

// passwd sets a web password (argon2id). Every session of the user ends:
// a changed password signs out everywhere; a lockout is lifted.
func (m *Module) passwd(c *module.Call) (any, error) {
	p := c.Params.(*api.PasswdParams)
	if err := validate.UserName(p.User, "user"); err != nil {
		return nil, err
	}
	u, err := m.Directory.User(p.User)
	if err != nil {
		return nil, fault.New(fault.NotFound, "user %s does not exist", p.User)
	}
	if u.UID < FirstHumanUID {
		return nil, fault.New(fault.Invalid, "%s is a system account: no web password", p.User)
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
			a, err = port.Account{User: p.User}, nil
		}
		if err != nil {
			return err
		}
		// a new password also lifts a lockout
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
