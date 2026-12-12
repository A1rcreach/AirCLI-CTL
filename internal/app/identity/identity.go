// Package identity answers "who is asking". It resolves kernel peer
// credentials (SO_PEERCRED) and user names into subjects, keeps the own
// account store of the web channel (argon2id password hashes, delegation
// sessions), issues delegation tokens bound to a user and an expiry
// (identity.login), and turns a delegated request of the CTL service
// into the logged-in user's subject. Host accounts stay the only source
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
			return r.DeletePassword(e.Subject)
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
	local := module.Local
	return []module.OpDef{
		{Op: api.OpIdentityWhoami, Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: m.whoami},
		{Op: api.OpIdentityLogin, Class: access.PublicRead, Effect: local, Confirm: module.ConfirmClick, Resource: module.NoResource, Handler: m.login},
		{Op: api.OpIdentityLogout, Class: access.PublicRead, Effect: local, Confirm: module.ConfirmClick, Resource: module.NoResource, Handler: m.logout},
		{Op: api.OpIdentityPasswd, Class: access.SelfOrAdmin, Effect: local, Confirm: module.ConfirmClick, Resource: user, Handler: m.passwd},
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

// login checks a password and issues a delegation token. Only the CTL
// service's own connection may log users in.
func (m *Module) login(c *module.Call) (any, error) {
	if !m.IsDelegate(c.Subject) {
		return nil, fault.New(fault.Denied, "only the CTL service account may log users in")
	}
	p := c.Params.(*api.LoginParams)
	bad := fault.New(fault.Denied, "wrong user name or password")
	if validate.UserName(p.User, "user") != nil {
		return nil, bad
	}
	if _, err := m.delegable(c.Ctx, p.User); err != nil {
		return nil, bad
	}
	var hash string
	if err := m.Store.Read(c.Ctx, func(r Repo) error { var err error; hash, err = r.Password(p.User); return err }); err != nil {
		if errors.Is(err, fault.NotFound) {
			return nil, bad
		}
		return nil, err
	}
	if !m.Passwords.Verify(hash, p.Password) {
		return nil, bad
	}
	token := m.Env.IDs.Token()
	now := m.Env.Now().Unix()
	s := port.Session{TokenSHA256: tokenHash(token), User: p.User, CreatedAt: now, ExpiresAt: now + int64(m.Delegation.TTL/time.Second)}
	if err := m.Store.Write(c.Ctx, func(r Repo) error { return r.AddSession(s) }); err != nil {
		return nil, err
	}
	return api.LoginResult{User: p.User, Token: token, ExpiresAt: s.ExpiresAt}, nil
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
// a changed password signs out everywhere.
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
		if err := r.SetPassword(p.User, hash, m.Env.Now().Unix()); err != nil {
			return err
		}
		_, err := r.DeleteSessionsOf(p.User)
		return err
	}); err != nil {
		return nil, err
	}
	return api.OpResult{Message: "password set for " + p.User}, nil
}
