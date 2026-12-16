// Package access is the pure access model: who asks (Subject), about what
// (Resource), the question (Request), the answer (Decision) and the proof
// handed to a use case (Grant). Role permissions extend the built-in rules.
// The host agent's only authorization is app/dispatch.Decide (root and the control
// service); the control service decides for accounts (control/app/authz) and
// forwards its grant.
package access

// Peer is the kernel-reported identity of a connection (SO_PEERCRED).
type Peer struct {
	UID uint32
	GID uint32
	PID int32
	// Cert is the client certificate a mutual TLS link connection was
	// admitted with (zero for a unix connection, whose kernel uid is the
	// identity); the host agent checks it is still valid at every frame.
	Cert Cert
}

// Cert names a link client certificate: its link (api.ChannelCTL) and its
// serial (lower-case hexadecimal).
type Cert struct {
	Link   string
	Serial string
}

// TCP reports a connection that arrived over the TCP link (mutual TLS):
// requests carrying plaintext are refused on it.
func (p Peer) TCP() bool { return p.Cert.Serial != "" }

// Subject is the caller of one request: root on a local connection, the
// control service's own connection (acting for an account it has resolved,
// control/app/identity), or a daemon background loop. Resolved per
// connection by the Resolver.
type Subject struct {
	UID  uint32 // kernel uid of the connection (audit)
	PID  int32
	User string // account name, Root, CTLService or "internal:<loop>"
	// Host is the host account the subject is bound to ("" if none): it
	// owns host resources (the host user itself, its SSH keys).
	Host string
	// Delegate is the account that acted for User ("" = direct).
	Delegate string
	// Via is the channel the request names ("web"); an annotation only.
	Via string
}

// Reserved subject names: never account names.
const (
	Root       = "root"
	CTLService = "control-service"
	// RemoteCLI is a connection admitted by the remote CLI listener's
	// link key: it may only sign in, sign out and present session tokens.
	RemoteCLI = "remote-cli"
)

// Name is the subject as recorded in audit and journal.
func (s Subject) Name() string { return s.User }

// ResourceKind names what a request is about.
type ResourceKind string

// Resource kinds.
const (
	None         ResourceKind = "none"
	Service      ResourceKind = "service"
	HostUser     ResourceKind = "host_user"
	Group        ResourceKind = "group"
	SSHKey       ResourceKind = "sshkey"
	Notification ResourceKind = "notification"
	Secret       ResourceKind = "secret"
	Account      ResourceKind = "account"
	System       ResourceKind = "system"
)

// Resource are the facts policy may look at, loaded by the operation's
// resource loader in one read transaction before evaluation.
type Resource struct {
	Kind  ResourceKind
	Name  string
	Owner string // account/notification: the owning account
	// HostOwner is the host user owning a host resource (host user, SSH key).
	HostOwner string
	Revision  int64 // revision seen at authorization; writes CAS against it
}

// Target names the resource as the audit records it: "kind:name", the
// kind alone for an unnamed one, "" for a request about nothing.
func (r Resource) Target() string {
	switch {
	case r.Kind == "" || r.Kind == None:
		return ""
	case r.Name == "":
		return string(r.Kind)
	}
	return string(r.Kind) + ":" + r.Name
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
	// Rule is the matched rule: "builtin/admin", "builtin/self",
	// "builtin/role-read", "grant:<id>",
	// "builtin/deny".
	Rule string
	// ReasonCode is the reason as a fixed word (ReasonCodes, or the
	// control service's code of a forwarded grant); Detail says it in
	// English.
	ReasonCode string
	Detail     string
	Scope      Scope
	// Target is the resource the decision was about, as the audit
	// records it (Resource.Target).
	Target string
}

// The fixed words of a daemon decision's reason (Decision.ReasonCode); a
// forwarded request carries the control service's word instead.
const (
	ReasonLocalRoot         = "local-root"
	ReasonControlService    = "control-service"
	ReasonUnknownOp         = "unknown-op"
	ReasonInternalOnly      = "internal-only"
	ReasonNotReachable      = "not-reachable"
	ReasonInvalidRequest    = "invalid-request"
	ReasonBadEnvelope       = "bad-envelope"
	ReasonDelegationRefused = "delegation-refused"
	ReasonDelegateLimit     = "delegate-limit"
	ReasonPlaintext         = "plaintext-over-tcp"
	ReasonOutsideSession    = "outside-session"
)

// ReasonCodes are all the fixed words of a daemon decision.
var ReasonCodes = []string{ReasonLocalRoot, ReasonControlService, ReasonUnknownOp, ReasonInternalOnly, ReasonNotReachable,
	ReasonInvalidRequest, ReasonBadEnvelope, ReasonDelegationRefused, ReasonDelegateLimit, ReasonPlaintext, ReasonOutsideSession}

// Grant is handed to the use case; it is the only proof of authorization.
type Grant struct {
	Decision Decision
	Resource Resource
}

// Full reports whether the grant carries full (admin) visibility.
func (g Grant) Full() bool { return g.Decision.Scope == ScopeFull }
