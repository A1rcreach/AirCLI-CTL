// Package policy is the CTL service's authorization: who may perform
// which operation on what (refactor-plan T-08: every account request is
// decided here, the daemon only checks the link). It is the policy the
// daemon used to evaluate: built-in classes per operation, the built-in
// roles admin and user, and the rules of the roles' versions in effect
// over public reads and service operations; an account holds any number
// of roles and their union applies. Pure: the caller loads the versions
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
	PublicRead                   // a role whose version lists it; Scope from the resource (own/public), admin full
	AdminOnly                    // admin only
	SelfOrAdmin                  // the resource owner or admin
	ServiceOp                    // admin, or a role rule selecting the service(s)
	LinkOnly                     // the CTL service's own requests (link plans, background renewal): never for an account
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

// Delegable reports whether a role's rules may name operations of the
// class: public reads and service operations.
func (c Class) Delegable() bool { return c == PublicRead || c == ServiceOp }

// Built-in roles: admin may do everything and is locked (it cannot be
// changed, deleted or given rules); user is the default role (public
// reads by its factory template; it can be edited, reset and rolled back).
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
	Setting      = "setting"
	Session      = "session"
)

// Facts are the facts of a service a selector selects on.
type Facts struct {
	Name      string
	Kind      string
	Origin    string
	Runtime   string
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

// Target names the resource as the audit records it: "kind:name", the
// kind alone for an unnamed one, "" for a request about nothing.
func (r Resource) Target() string {
	switch {
	case r.Kind == "" || r.Kind == None:
		return ""
	case r.Name == "":
		return r.Kind
	}
	return r.Kind + ":" + r.Name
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
	// ReasonCode is the decision's reason as a fixed word (ReasonCodes).
	ReasonCode string
	// Roles are the role versions the decision was made on (role:<name>`<version>).
	Roles []string
	// Revision is the authorization revision the decision was made on
	// (set by the authorizer from the snapshot it evaluated).
	Revision int64
}

// The fixed words of a decision's reason (Decision.ReasonCode).
const (
	ReasonEntry            = "entry"
	ReasonSelf             = "self"
	ReasonAdmin            = "admin"
	ReasonOwner            = "owner"
	ReasonRole             = "role"
	ReasonUnknownOp        = "unknown-op"
	ReasonClassLinkOnly    = "class-link-only"
	ReasonNoAccount        = "no-account"
	ReasonNotOwner         = "not-owner"
	ReasonNoRole           = "no-role"
	ReasonNotListed        = "not-listed"
	ReasonClassAdminOnly   = "class-admin-only"
	ReasonNoFacts          = "no-service-facts"
	ReasonSelectorMismatch = "selector-mismatch"
	ReasonNoRule           = "no-rule"
	ReasonAccountDisabled  = "account-disabled"
	ReasonAccountGone      = "account-gone"
	ReasonUnreadable       = "unreadable"
	ReasonAutoRenew        = "auto-renew"
	ReasonAutoCorrect      = "auto-correct"
	ReasonSecretRotated    = "secret-rotated"
	ReasonInternalOp       = "internal-op"
)

// ReasonCodes are all the fixed reason words.
var ReasonCodes = []string{ReasonEntry, ReasonSelf, ReasonAdmin, ReasonOwner, ReasonRole, ReasonUnknownOp, ReasonClassLinkOnly,
	ReasonNoAccount, ReasonNotOwner, ReasonNoRole, ReasonNotListed, ReasonClassAdminOnly, ReasonNoFacts, ReasonSelectorMismatch,
	ReasonNoRule, ReasonAccountDisabled, ReasonAccountGone, ReasonUnreadable, ReasonAutoRenew, ReasonAutoCorrect, ReasonSecretRotated, ReasonInternalOp}

// ServiceSelector selects the services a rule covers.
type ServiceSelector struct {
	Names     []string `json:"names"`      // empty = any
	Kinds     []string `json:"kinds"`      // empty = any
	PlainOnly bool     `json:"plain_only"` // only plain services
}

// Selects reports whether the selector covers a service, and why not.
func (s ServiceSelector) Selects(f Facts) (bool, string) {
	if len(s.Names) > 0 && !slices.Contains(s.Names, f.Name) {
		return false, "service " + f.Name + " is not selected by the rule"
	}
	if len(s.Kinds) > 0 && !slices.Contains(s.Kinds, f.Kind) {
		return false, "kind " + f.Kind + " is not selected by the rule"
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
	case f.Runtime != "systemd":
		return ": runtime " + f.Runtime
	case f.Hardening != "strict":
		return ": hardening " + f.Hardening
	default:
		return ": runs as " + f.RunUser + ":" + f.RunGroup
	}
}

func deny(code, rule, reason string) Decision {
	return Decision{Allow: false, Rule: rule, Reason: reason, ReasonCode: code}
}

// Evaluate decides a request against the versions in effect of the
// subject's roles and records each step (policy.explain). Only
// control/app/authz calls it (archtest policy-entry).
func Evaluate(r Request, versions []Version) (Decision, []string) {
	var trace []string
	step := func(f string, a ...any) { trace = append(trace, fmt.Sprintf(f, a...)) }
	class := r.Class
	if class < Entry || class > LinkOnly {
		step("no built-in class for %s", r.Op)
		return deny(ReasonUnknownOp, "default-deny", "unknown operation"), trace
	}
	step("class %s", class)
	switch class {
	case LinkOnly:
		return deny(ReasonClassLinkOnly, "default-deny", r.Op+" is sent by the CTL service itself, never for an account"), trace
	case Entry:
		return Decision{Allow: true, Rule: "builtin:entry", Reason: "an entry form, before an account is known", Scope: ScopePublic, ReasonCode: ReasonEntry}, trace
	}
	if r.Subject.User == "" {
		step("no account is signed in")
		return deny(ReasonNoAccount, "default-deny", "requires a signed-in account"), trace
	}
	if class == Self {
		step("acts on the calling account %s", r.Subject.User)
		return Decision{Allow: true, Rule: "builtin:self", Reason: "acts on the caller itself", Scope: ScopeOwn, ReasonCode: ReasonSelf}, trace
	}
	if r.Subject.Admin() {
		step("role admin")
		return Decision{Allow: true, Rule: "builtin:admin", Reason: "admin", Scope: ScopeFull, ReasonCode: ReasonAdmin}, trace
	}
	own := owns(r.Subject, r.Resource)
	if class == SelfOrAdmin {
		if own {
			step("resource owner %s is the subject", r.Resource.Owner)
			return Decision{Allow: true, Rule: "builtin:self", Reason: "own resource", Scope: ScopeOwn, ReasonCode: ReasonOwner}, trace
		}
		return deny(ReasonNotOwner, "default-deny", "requires admin or the owner"), trace
	}
	if len(r.Subject.Roles) == 0 {
		step("account %s holds no role", r.Subject.User)
		return deny(ReasonNoRole, "no-role", "the account holds no role: only its own resources"), trace
	}
	step("roles %s, not admin", strings.Join(r.Subject.Roles, ","))
	switch class {
	case PublicRead:
		scope := ScopePublic
		if own {
			scope = ScopeOwn
		}
		for _, v := range versions {
			if !slices.Contains(r.Subject.Roles, v.Role) {
				continue
			}
			for i, ru := range v.Rules {
				if !ru.Lists(r.Op) {
					step("%s rule %d does not apply: it does not list %s", v.Label(), i+1, r.Op)
				}
			}
			if slices.ContainsFunc(v.Rules, func(ru Rule) bool { return ru.Lists(r.Op) }) {
				step("%s lists %s", v.Label(), r.Op)
				return Decision{Allow: true, Rule: v.Label(), Reason: "a public read listed by role " + v.Role, Scope: scope, ReasonCode: ReasonRole}, trace
			}
		}
		return deny(ReasonNotListed, "default-deny", "no role of "+strings.Join(r.Subject.Roles, ",")+" lists "+r.Op), trace
	case AdminOnly:
		return deny(ReasonClassAdminOnly, "default-deny", "requires admin"), trace
	case ServiceOp:
		return grants(r, versions, step), trace
	}
	return deny(ReasonNoRule, "default-deny", "no rule"), trace
}

// grants matches the rules of the subject's roles (their union) for a
// service operation: every service involved must be selected by one rule.
func grants(r Request, versions []Version, step func(string, ...any)) Decision {
	facts := targets(r.Resource)
	if len(facts) == 0 {
		return deny(ReasonNoFacts, "default-deny", "requires admin (no service facts to match a rule against)")
	}
	code, reason := ReasonNoRule, "no rule of roles "+strings.Join(r.Subject.Roles, ",")+" covers "+r.Op
	for _, v := range versions {
		if !slices.Contains(r.Subject.Roles, v.Role) {
			continue
		}
		for i, ru := range v.Rules {
			if !ru.CoversOp(r.Op) {
				step("%s rule %d does not apply: it does not cover %s", v.Label(), i+1, r.Op)
				continue
			}
			ok, why := true, ""
			for _, f := range facts {
				if ok, why = ru.Selector.Selects(f); !ok {
					break
				}
			}
			if !ok {
				step("%s rule %d does not apply: %s", v.Label(), i+1, why)
				code, reason = ReasonSelectorMismatch, why
				continue
			}
			step("%s rule %d matches", v.Label(), i+1)
			return Decision{Allow: true, Rule: v.Label(), Reason: "permitted to role " + v.Role, Scope: ScopeOwn, ReasonCode: ReasonRole}
		}
	}
	return deny(code, "default-deny", reason)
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
