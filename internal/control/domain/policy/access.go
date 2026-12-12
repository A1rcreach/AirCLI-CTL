// Package policy is the CTL service's authorization: who may perform
// which operation on what (refactor-plan T-08: every account request is
// decided here, the daemon only checks the link). It is the policy the
// daemon used to evaluate: built-in classes per operation, the built-in
// roles admin and user, and the permissions of custom roles over
// service operations; an account holds any number of roles and their
// union applies. Pure: the caller loads the permissions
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
	Entry       Class = iota + 1 // the entries' forms before an account is known (sign-in, OIDC endpoints): anyone
	Self                         // acts only on the calling account itself: any signed-in account, never part of a role
	PublicRead                   // holders of any role; Scope from the resource (own/public), admin full
	AdminOnly                    // admin only
	SelfOrAdmin                  // the resource owner or admin
	ServiceOp                    // admin, or a role permission on the service(s)
	LinkOnly                     // the CTL service's own link requests (plans): never for an account
)

var classNames = [...]string{"", "entry", "self", "public-read", "admin-only", "self-or-admin", "service-op", "link-only"}

func (c Class) String() string {
	if c < Entry || c > LinkOnly {
		return "invalid"
	}
	return classNames[c]
}

// ParseClass is the class a name (String) stands for.
func ParseClass(s string) (Class, bool) {
	for c := Entry; c <= LinkOnly; c++ {
		if c.String() == s {
			return c, true
		}
	}
	return 0, false
}

// Delegable reports whether a permission may name operations of the class.
func (c Class) Delegable() bool { return c == ServiceOp }

// CheckDelegable checks that op (or every op of a "prefix.*" wildcard
// that exists) may be permitted to a role: only service operations can.
// A self operation acts on the calling account itself and is never part
// of any role.
func CheckDelegable(classes map[string]Class, op string) error {
	if prefix, ok := strings.CutSuffix(op, "*"); ok && strings.HasSuffix(prefix, ".") {
		for o, c := range classes {
			if strings.HasPrefix(o, prefix) && len(o) > len(prefix) && c.Delegable() {
				return nil
			}
		}
		return fmt.Errorf("%s selects no service operation", op)
	}
	c, ok := classes[op]
	switch {
	case !ok:
		return fmt.Errorf("unknown operation %s", op)
	case c == Self:
		return fmt.Errorf("%s acts only on the calling account (class self): it is never part of a role", op)
	case !c.Delegable():
		return fmt.Errorf("%s is class %s: only service operations can be permitted to a role", op, c)
	}
	return nil
}

// Built-in roles: admin may do everything and is locked (it cannot be
// changed, deleted or given rules); user is the default role (public
// reads and its own resources).
const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

// BuiltinRole reports whether name is a built-in role.
func BuiltinRole(name string) bool { return name == RoleAdmin || name == RoleUser }

// Subject is the account a request runs for.
type Subject struct {
	User  string   // account name ("" = not signed in)
	Roles []string // the roles assigned to the account (their union applies)
	Host  string   // bound host user ("" = unbound)
}

// Admin reports whether the subject holds the admin role.
func (s Subject) Admin() bool { return slices.Contains(s.Roles, RoleAdmin) }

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

// Evaluate decides a request against the permissions of the custom roles
// and records each step (policy.explain). Only control/app/authz calls
// it (archtest policy-entry).
func Evaluate(r Request, perms []Permission) (Decision, []string) {
	var trace []string
	step := func(f string, a ...any) { trace = append(trace, fmt.Sprintf(f, a...)) }
	class := r.Class
	if class < Entry || class > LinkOnly {
		step("no built-in class for %s", r.Op)
		return deny("default-deny", "unknown operation"), trace
	}
	step("class %s", class)
	switch class {
	case LinkOnly:
		return deny("default-deny", r.Op+" is sent by the CTL service itself, never for an account"), trace
	case Entry:
		return Decision{Allow: true, Rule: "builtin:entry", Reason: "an entry form, before an account is known", Scope: ScopePublic}, trace
	}
	if r.Subject.User == "" {
		step("no account is signed in")
		return deny("default-deny", "requires a signed-in account"), trace
	}
	if class == Self {
		step("acts on the calling account %s", r.Subject.User)
		return Decision{Allow: true, Rule: "builtin:self", Reason: "acts on the caller itself", Scope: ScopeOwn}, trace
	}
	if r.Subject.Admin() {
		step("role admin")
		return Decision{Allow: true, Rule: "builtin:admin", Reason: "admin", Scope: ScopeFull}, trace
	}
	own := owns(r.Subject, r.Resource)
	if class == SelfOrAdmin {
		if own {
			step("resource owner %s is the subject", r.Resource.Owner)
			return Decision{Allow: true, Rule: "builtin:self", Reason: "own resource", Scope: ScopeOwn}, trace
		}
		return deny("default-deny", "requires admin or the owner"), trace
	}
	if len(r.Subject.Roles) == 0 {
		step("account %s holds no role", r.Subject.User)
		return deny("no-role", "the account holds no role: only its own resources"), trace
	}
	step("roles %s, not admin", strings.Join(r.Subject.Roles, ","))
	switch class {
	case PublicRead:
		scope := ScopePublic
		if own {
			scope = ScopeOwn
		}
		return Decision{Allow: true, Rule: "builtin:public-read", Reason: "readable by any role holder", Scope: scope}, trace
	case AdminOnly:
		return deny("default-deny", "requires admin"), trace
	case ServiceOp:
		return grants(r, perms, step, trace)
	}
	return deny("default-deny", "no rule"), trace
}

// grants matches the permissions of the subject's roles (their union) for
// a service operation: every service involved must be selected by one
// permission.
func grants(r Request, perms []Permission, step func(string, ...any), trace []string) (Decision, []string) {
	facts := targets(r.Resource)
	if len(facts) == 0 {
		return deny("default-deny", "requires admin (no service facts to match a grant against)"), trace
	}
	reason := "no permission of roles " + strings.Join(r.Subject.Roles, ",") + " covers " + r.Op
	for _, g := range perms {
		if !slices.Contains(r.Subject.Roles, g.Role) || !g.CoversOp(r.Op) {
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
