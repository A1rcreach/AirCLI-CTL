package access

// Class is the built-in rule class of an operation: which subjects the
// policy lets perform it before role permissions are considered. Every
// operation declares exactly one class in its module's op table.
type Class int

// Classes.
const (
	PublicRead   Class = iota + 1 // anyone; Scope from the resource (own/public), admin full
	AdminOnly                     // admin only
	SelfOrAdmin                   // the resource owner or admin
	ServiceOp                     // admin, or a role permission on the service(s)
	InternalOnly                  // a daemon background loop, on a plain service
	LinkOnly                      // local root or the CTL service itself, never on behalf of an account
)

func (c Class) String() string {
	if c < PublicRead || c > LinkOnly {
		return "invalid"
	}
	return [...]string{"", "public-read", "admin-only", "self-or-admin", "service-op", "internal-only", "link-only"}[c]
}

// Delegable reports whether operations of class c may be named by a role
// permission: only service operations; everything else is admin-only by
// nature (or open to everyone already).
func (c Class) Delegable() bool { return c == ServiceOp }
