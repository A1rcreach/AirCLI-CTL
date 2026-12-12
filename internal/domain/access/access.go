// Package access is the pure access model: who asks (Subject), about what
// (Resource), the question (Request), the answer (Decision) and the proof
// handed to a use case (Grant). Role permissions extend the built-in rules.
// The daemon's only authorization is app/dispatch.Decide (root and the CTL
// service); the CTL service decides for accounts (control/app/authz) and
// forwards its grant.
package access

// Peer is the kernel-reported identity of a connection (SO_PEERCRED).
type Peer struct {
	UID uint32
	GID uint32
	PID int32
	// Link is the admission that vouched for a TCP connection ("" for a
	// unix connection, whose kernel uid is the identity; RemoteCLI for
	// the remote CLI listener).
	Link string
	// TCP marks a connection that arrived over TCP (the shared-secret
	// link): requests carrying plaintext are refused on it.
	TCP bool
}

// Subject is the caller of one request: root on a local connection, the
// CTL service's own connection (acting for an account it has resolved,
// control/app/identity), or a daemon background loop. Resolved per
// connection by the Resolver.
type Subject struct {
	UID  uint32 // kernel uid of the connection (audit)
	PID  int32
	User string // account name, Root, CTLService or "internal:<loop>"
	// Role is the account's role (RoleAdmin for root; "" for the CTL
	// service's own connection and internal loops).
	Role string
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
	CTLService = "ctl-service"
	// RemoteCLI is a connection admitted by the remote CLI listener's
	// link key: it may only sign in, sign out and present session tokens.
	RemoteCLI = "remote-cli"
)

// Built-in roles: RoleAdmin may do everything; RoleMember holds no
// permission (public reads and its own resources only). Custom roles are
// defined by app/policy and carry permissions.
const (
	RoleAdmin  = "admin"
	RoleMember = "member"
)

// BuiltinRole reports whether name is a built-in role.
func BuiltinRole(name string) bool { return name == RoleAdmin || name == RoleMember }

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
	// "builtin:public-read", "grant:<id>",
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
