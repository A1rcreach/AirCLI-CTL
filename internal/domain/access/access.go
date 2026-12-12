// Package access is the pure access model: who asks (Subject), about what
// (Resource), the question (Request), the answer (Decision) and the proof
// handed to a use case (Grant). Group grants extend the built-in rules.
// The only evaluator is app/authz, called once per request by app/dispatch.
package access

import (
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
)

// Peer is the kernel-reported identity of a connection (SO_PEERCRED).
type Peer struct {
	UID uint32
	GID uint32
	PID int32
}

// Subject is the caller of one request: the kernel-attested connection
// owner, or the user a delegate connection represents (Delegate names
// the delegate account then). Resolved per request. There is
// deliberately no Admin field: only policy decides roles.
type Subject struct {
	UID    uint32
	GID    uint32
	PID    int32
	User   string
	Groups []string // names, from the group database (primary group included)
	// Internal names a background loop of the daemon itself ("reconciler",
	// "monitor"); empty for external requests.
	Internal string
	// Delegate is the account that acted for User ("" = direct).
	Delegate string
	// Via is the channel the request names ("web"); an annotation only.
	Via string
}

// Internal returns the subject of a daemon background loop.
func Internal(name string) Subject { return Subject{User: "internal:" + name, Internal: name} }

// Name is the subject as recorded in audit and journal.
func (s Subject) Name() string { return s.User }

// ResourceKind names what a request is about.
type ResourceKind string

// Resource kinds.
const (
	None         ResourceKind = "none"
	Service      ResourceKind = "service"
	User         ResourceKind = "user"
	Group        ResourceKind = "group"
	SSHKey       ResourceKind = "sshkey"
	Notification ResourceKind = "notification"
	Secret       ResourceKind = "secret"
	System       ResourceKind = "system"
)

// Resource are the facts policy may look at, loaded by the operation's
// resource loader in one read transaction before evaluation.
type Resource struct {
	Kind     ResourceKind
	Name     string
	Owner    string         // key/user/notification: the owning user
	Service  *service.Facts // existing service (nil if absent)
	Proposed *service.Facts // create/update/set_desired: facts after the change
	// Services is set when a request covers several services
	// (reconcile.apply): every one must be permitted.
	Services []service.Facts
	Revision int64 // revision seen at authorization; writes CAS against it
}

// Request is one authorization question.
type Request struct {
	Subject  Subject
	Op       string
	Class    Class // from the operation's definition
	Write    bool
	Resource Resource
}

// Scope is the visibility a read operation was granted.
type Scope string

// Scopes.
const (
	ScopeFull   Scope = "full"   // admin: everything
	ScopeOwn    Scope = "own"    // the subject's own resource
	ScopePublic Scope = "public" // what anyone may see
)

// Decision is the policy's answer.
type Decision struct {
	Allow bool
	// Rule is the matched rule: "builtin:admin", "builtin:self",
	// "builtin:public-read", "builtin:internal-auto", "grant:<id>",
	// "default-deny".
	Rule   string
	Reason string
	Scope  Scope
}

// Grant is handed to the use case; it is the only proof of authorization.
type Grant struct {
	Decision Decision
	Resource Resource
}

// Full reports whether the grant carries full (admin) visibility.
func (g Grant) Full() bool { return g.Decision.Scope == ScopeFull }

// ServiceSelector narrows a group grant to some services.
type ServiceSelector struct {
	Names     []string `json:"names"`      // empty = any
	Kinds     []string `json:"kinds"`      // empty = any
	PlainOnly bool     `json:"plain_only"` // only plain services
}

// GroupGrant delegates operations to the members of a group.
type GroupGrant struct {
	ID        int64
	Group     string
	Ops       []string // exact op names or a "service.*" style prefix wildcard
	Selector  ServiceSelector
	Note      string
	CreatedBy string
	CreatedAt int64
}

// CoversOp reports whether the grant names op.
func (g GroupGrant) CoversOp(op string) bool {
	for _, o := range g.Ops {
		if o == op || strings.HasSuffix(o, ".*") && strings.HasPrefix(op, strings.TrimSuffix(o, "*")) {
			return true
		}
	}
	return false
}

// Selects reports whether the selector admits a service; the reason
// explains a refusal.
func (s ServiceSelector) Selects(f service.Facts) (bool, string) {
	if len(s.Names) > 0 && !slices.Contains(s.Names, f.Name) {
		return false, "service " + f.Name + " is not selected by the grant"
	}
	if len(s.Kinds) > 0 && !slices.Contains(s.Kinds, f.Kind) {
		return false, "kind " + f.Kind + " is not selected by the grant"
	}
	if s.PlainOnly && !f.Plain {
		return false, "service " + f.Name + " is not plain" + notPlainWhy(f)
	}
	return true, ""
}

func notPlainWhy(f service.Facts) string {
	switch {
	case len(f.Approvals) > 0:
		return ": has " + strings.Join(f.Approvals, ", ") + " approval"
	case f.Origin != service.OriginManaged:
		return ": origin " + string(f.Origin)
	case f.Kind == "system":
		return ": kind system"
	case f.Backend != service.BackendSystemd:
		return ": backend " + string(f.Backend)
	case f.Hardening != service.HardeningStrict:
		return ": hardening " + f.Hardening
	default:
		return ": runs as " + f.RunUser + ":" + f.RunGroup
	}
}

// MemberOf reports whether the subject is in any of groups.
func (s Subject) MemberOf(groups []string) bool {
	for _, g := range s.Groups {
		if slices.Contains(groups, g) {
			return true
		}
	}
	return false
}
