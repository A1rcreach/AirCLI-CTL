// Package policy is the CTL service's authorization: who may perform
// which operation on what (refactor-plan T-08: every account request is
// decided here, the daemon only checks the link). It is the policy the
// daemon used to evaluate, moved as is: built-in classes per operation,
// the built-in roles admin and member, and the permissions of custom
// roles over service operations. Pure: the caller loads the permissions
// and the facts of the target (access.describe for daemon-owned targets).
package policy

import (
	"fmt"
	"slices"
	"strings"
)

// Class is the built-in class of an operation.
type Class int

const (
	PublicRead   Class = iota + 1 // anyone; Scope from the resource (own/public), admin full
	AdminOnly                     // admin only
	SelfOrAdmin                   // the resource owner or admin
	ServiceOp                     // admin, or a role permission on the service(s)
	InternalOnly                  // the daemon's own loops: never through the CTL service
	LinkOnly                      // the CTL service's own link requests (plans): never for an account
)

func (c Class) String() string {
	if c < PublicRead || c > LinkOnly {
		return "invalid"
	}
	return [...]string{"", "public-read", "admin-only", "self-or-admin", "service-op", "internal-only", "link-only"}[c]
}

// ParseClass is the class a name (String) stands for.
func ParseClass(s string) (Class, bool) {
	for c := PublicRead; c <= LinkOnly; c++ {
		if c.String() == s {
			return c, true
		}
	}
	return 0, false
}

// Delegable reports whether a permission may name operations of the class.
func (c Class) Delegable() bool { return c == ServiceOp }

// Delegable reports whether op (or every op of a "prefix.*" wildcard that
// exists) may be granted to a custom role.
func Delegable(classes map[string]Class, op string) bool {
	if prefix, ok := strings.CutSuffix(op, "*"); ok && strings.HasSuffix(prefix, ".") {
		for o, c := range classes {
			if strings.HasPrefix(o, prefix) && len(o) > len(prefix) && c.Delegable() {
				return true
			}
		}
		return false
	}
	c, ok := classes[op]
	return ok && c.Delegable()
}

// Built-in roles.
const (
	RoleAdmin  = "admin"
	RoleMember = "member"
)

// BuiltinRole reports whether name is a built-in role.
func BuiltinRole(name string) bool { return name == RoleAdmin || name == RoleMember }

// Subject is the account a request runs for.
type Subject struct {
	User string // account name
	Role string
	Host string // bound host user ("" = unbound)
}

// Resource kinds.
const (
	None         = "none"
	Service      = "service"
	User         = "user"
	Group        = "group"
	SSHKey       = "sshkey"
	Notification = "notification"
	Secret       = "secret"
	Account      = "account"
	System       = "system"
)

// Facts are the facts of a service a permission selects on.
type Facts struct {
	Name      string
	Kind      string
	Origin    string
	Backend   string
	RunUser   string
	RunGroup  string
	Hardening string
	Approvals []string
	Plain     bool
}

// Resource is the target of a request as policy sees it.
type Resource struct {
	Kind      string
	Name      string
	Owner     string // the owning account
	HostOwner string // the owning host user
	Service   *Facts // existing service
	Proposed  *Facts // the service after a create/update
	Services  []Facts
	Revision  int64
}

// Request is one decision to make.
type Request struct {
	Subject  Subject
	Op       string
	Class    Class
	Resource Resource
}

// Scope is what a granted request may see or touch.
type Scope string

const (
	ScopeFull   Scope = "full"
	ScopeOwn    Scope = "own"
	ScopePublic Scope = "public"
)

// Decision is the answer, with the rule that decided.
type Decision struct {
	Allow  bool
	Rule   string
	Reason string
	Scope  Scope
}

// ServiceSelector selects the services a permission covers.
type ServiceSelector struct {
	Names     []string `json:"names"`      // empty = any
	Kinds     []string `json:"kinds"`      // empty = any
	PlainOnly bool     `json:"plain_only"` // only plain services
}

// Permission lets a custom role perform service operations on selected
// services.
type Permission struct {
	ID        int64
	Role      string
	Ops       []string // exact op names or a "service.*" style prefix wildcard
	Selector  ServiceSelector
	Note      string
	CreatedBy string
	CreatedAt int64
}

// CoversOp reports whether the permission names op.
func (g Permission) CoversOp(op string) bool {
	for _, o := range g.Ops {
		if o == op || strings.HasSuffix(o, ".*") && strings.HasPrefix(op, strings.TrimSuffix(o, "*")) {
			return true
		}
	}
	return false
}

// Selects reports whether the selector covers a service, and why not.
func (s ServiceSelector) Selects(f Facts) (bool, string) {
	if len(s.Names) > 0 && !slices.Contains(s.Names, f.Name) {
		return false, "service " + f.Name + " is not selected by the permission"
	}
	if len(s.Kinds) > 0 && !slices.Contains(s.Kinds, f.Kind) {
		return false, "kind " + f.Kind + " is not selected by the permission"
	}
	if s.PlainOnly && !f.Plain {
		return false, "service " + f.Name + " is not plain" + notPlainWhy(f)
	}
	return true, ""
}

func notPlainWhy(f Facts) string {
	switch {
	case len(f.Approvals) > 0:
		return ": has " + strings.Join(f.Approvals, ", ") + " approval"
	case f.Origin != "managed":
		return ": origin " + f.Origin
	case f.Kind == "system":
		return ": kind system"
	case f.Backend != "systemd":
		return ": backend " + f.Backend
	case f.Hardening != "strict":
		return ": hardening " + f.Hardening
	default:
		return ": runs as " + f.RunUser + ":" + f.RunGroup
	}
}

func deny(rule, reason string) Decision { return Decision{Allow: false, Rule: rule, Reason: reason} }

// Evaluate decides a request against the permissions of all custom roles.
func Evaluate(r Request, perms []Permission) Decision {
	d, _ := Explain(r, perms)
	return d
}

// Explain decides a request and records each step (policy.explain).
func Explain(r Request, perms []Permission) (Decision, []string) {
	var trace []string
	step := func(f string, a ...any) { trace = append(trace, fmt.Sprintf(f, a...)) }
	class := r.Class
	if class < PublicRead || class > LinkOnly {
		step("no built-in class for %s", r.Op)
		return deny("default-deny", "unknown operation"), trace
	}
	step("class %s", class)
	if class == InternalOnly {
		return deny("default-deny", r.Op+" is internal to the daemon"), trace
	}
	if class == LinkOnly {
		return deny("default-deny", r.Op+" is sent by the CTL service itself, never for an account"), trace
	}
	if r.Subject.Role == RoleAdmin {
		step("role admin")
		return Decision{Allow: true, Rule: "builtin:admin", Reason: "admin", Scope: ScopeFull}, trace
	}
	step("role %q is not admin", r.Subject.Role)
	own := owns(r.Subject, r.Resource)
	switch class {
	case PublicRead:
		scope := ScopePublic
		if own {
			scope = ScopeOwn
		}
		return Decision{Allow: true, Rule: "builtin:public-read", Reason: "readable by anyone", Scope: scope}, trace
	case SelfOrAdmin:
		if own {
			step("resource owner %s is the subject", r.Resource.Owner)
			return Decision{Allow: true, Rule: "builtin:self", Reason: "own resource", Scope: ScopeOwn}, trace
		}
		return deny("default-deny", "requires admin or the owner"), trace
	case AdminOnly:
		return deny("default-deny", "requires admin"), trace
	case ServiceOp:
		return grants(r, perms, step, trace)
	}
	return deny("default-deny", "no rule"), trace
}

// grants matches the permissions of the subject's role for a service
// operation: every service involved must be selected.
func grants(r Request, perms []Permission, step func(string, ...any), trace []string) (Decision, []string) {
	facts := targets(r.Resource)
	if len(facts) == 0 {
		return deny("default-deny", "requires admin (no service facts to match a grant against)"), trace
	}
	if r.Subject.Role == "" || BuiltinRole(r.Subject.Role) {
		return deny("default-deny", fmt.Sprintf("role %q holds no permissions", r.Subject.Role)), trace
	}
	reason := "no permission of role " + r.Subject.Role + " covers " + r.Op
	for _, g := range perms {
		if g.Role != r.Subject.Role || !g.CoversOp(r.Op) {
			continue
		}
		ok, why := true, ""
		for _, f := range facts {
			if ok, why = g.Selector.Selects(f); !ok {
				break
			}
		}
		if !ok {
			step("permission %d (role %s) does not apply: %s", g.ID, g.Role, why)
			reason = why
			continue
		}
		step("permission %d (role %s) matches", g.ID, g.Role)
		return Decision{Allow: true, Rule: fmt.Sprintf("permission:%d", g.ID), Reason: "permitted to role " + g.Role, Scope: ScopeOwn}, trace
	}
	return deny("default-deny", reason), trace
}

func targets(res Resource) []Facts {
	var out []Facts
	if res.Service != nil {
		out = append(out, *res.Service)
	}
	if res.Proposed != nil {
		out = append(out, *res.Proposed)
	}
	return append(out, res.Services...)
}

// owns reports whether the subject owns the resource: an account resource
// of its own, or a host resource of the host user bound to it.
func owns(s Subject, res Resource) bool {
	return res.Owner != "" && res.Owner == s.User || res.HostOwner != "" && res.HostOwner == s.Host
}
