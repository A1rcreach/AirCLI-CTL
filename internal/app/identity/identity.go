// Package identity answers "who is asking": it resolves kernel peer
// credentials (SO_PEERCRED) and user names into subjects, and turns a
// delegated request (the web bridge acting for a logged-in user) into the
// represented user's subject. It owns identity questions
// (identity.whoami). It never decides access (app/authz does), and the
// admin lists stay with app/policy.
package identity

import (
	"context"
	"fmt"
	"regexp"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{
	Module:   "identity",
	Requires: []module.Name{"notify.inbox"},
	Provides: []module.Name{"identity.resolver"},
}

// Inbox counts a subject's unread notifications (for whoami).
type Inbox interface {
	Unread(ctx context.Context, s access.Subject, admin bool) int64
}

// Delegation is the root-owned delegation setting: the one account whose
// connections may act for others, and the group whose members it may
// represent. The zero value disables delegation.
type Delegation struct {
	User  string
	Group string
}

// Enabled reports whether a delegate account is configured.
func (d Delegation) Enabled() bool { return d.User != "" }

// Module is the identity use-case module.
type Module struct {
	Env        module.Env
	Directory  port.Directory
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

// Lookup resolves a subject by user name (policy.explain --subject, and
// the represented user of a delegated request).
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
	return m.Delegation.Enabled() && s.Internal == "" && s.UID != 0 && s.User == m.Delegation.User
}

// Represent turns a delegated request into the represented user's
// subject. Only the delegate account may delegate; the represented user
// must be a member of the delegation group and must not be uid 0. The
// result is authorized exactly as that user on the CLI.
func (m *Module) Represent(ctx context.Context, delegate access.Subject, as, via string) (access.Subject, error) {
	if !m.IsDelegate(delegate) {
		return delegate, fault.New(fault.Denied, "only the delegate account may act for another user")
	}
	if !viaRe.MatchString(via) {
		return delegate, fault.New(fault.Invalid, "a delegated request must name its channel (via)")
	}
	s, err := m.Lookup(ctx, as)
	if err != nil {
		return delegate, fault.New(fault.Denied, "the logged-in user has no host account")
	}
	if s.UID == 0 {
		return delegate, fault.New(fault.Denied, "uid 0 cannot be represented")
	}
	if !slices.Contains(s.Groups, m.Delegation.Group) {
		return delegate, fault.New(fault.Denied, "%s is not in the delegation group %s", as, m.Delegation.Group)
	}
	s.PID = delegate.PID
	s.Delegate = delegate.User
	s.Via = via
	return s, nil
}

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpIdentityWhoami, Class: access.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: m.whoami},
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
