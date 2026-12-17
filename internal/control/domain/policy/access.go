// Package policy is the control service's authorization: who may perform
// which operation on what (refactor-plan T-08: every account request is
// decided here, the host agent only checks the link). It is the policy the
// host agent used to evaluate: built-in classes per operation, the built-in
// roles admin and user, and the rules of the roles' versions in effect
// over public reads and service operations; an account holds any number
// of roles and their union applies. Pure: the caller loads the versions
// and the facts of the target (state.target for daemon-owned targets).
package policy

import (
	"slices"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

// Class is the built-in class of an operation.
type Class int

const (
	Anonymous    Class = iota + 1 // the entries' forms before an account is known (sign-in, OIDC endpoints): anyone
	Self                          // acts only on the calling account itself: any signed-in account, never part of a role
	RoleRead                      // a role whose version lists it; Scope from the resource (own/public), admin full
	AdminOnly                     // admin only
	OwnerOrAdmin                  // the resource owner or admin
	ServiceOp                     // admin, or a role rule selecting the service(s)
	Internal                      // the control service's own requests (link plans, background renewal): never for an account
)

var classNames = [...]string{"", "anonymous", "self", "role-read", "admin-only", "owner-or-admin", "service-op", "internal"}

func (c Class) String() string {
	if c < Anonymous || c > Internal {
		return "invalid"
	}
	return classNames[c]
}

// ParseClass is the class a name (String) stands for.
func ParseClass(s string) (Class, bool) {
	for c := Anonymous; c <= Internal; c++ {
		if c.String() == s {
			return c, true
		}
	}
	return 0, false
}

// Delegable reports whether a role's rules may name operations of the
// class: public reads and service operations.
func (c Class) Delegable() bool { return c == RoleRead || c == ServiceOp }

// Built-in roles: admin may do everything and is locked (it cannot be
// changed, deleted or given rules); user is the default role (public
// reads by its managed template; it can be edited, reset and rolled back).
const (
	RoleAdmin  = "admin"
	RoleMember = "member"
)

// BuiltinRole reports whether name is a built-in role.
func BuiltinRole(name string) bool { return name == RoleAdmin || name == RoleMember }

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
	None          = "none"
	Service       = "service"
	HostUser      = "host_user"
	Group         = "group"
	SSHKey        = "sshkey"
	Notification  = "notification"
	Secret        = "secret"
	Account       = "account"
	System        = "system"
	Setting       = "setting"
	Session       = "session"
	Site          = "site"
	Cert          = "cert"
	ChannelCert   = "channel_cert"
	RemoteCLICert = "remote_cli_cert"
	Node          = "node"
)

// Facts are the facts of a service a selector selects on.
type Facts struct {
	Name      string
	Home      string // the service root it lives in ("" = none)
	Origin    string
	Runtime   string
	RunUser   string
	RunGroup  string
	Hardening string
	Grants    []string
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
	Allow bool
	Rule  string
	// Detail says the reason in English (logs, errors, the audit).
	Detail string
	Scope  Scope
	// ReasonCode is the decision's reason as a fixed word (ReasonCodes).
	ReasonCode string
	// Roles are the role versions the decision was made on (role/<name>@<version>).
	Roles []string
	// Revision is the authorization revision the decision was made on
	// (set by the authorizer from the snapshot it evaluated).
	Revision int64
}

// The fixed words of a decision's reason (Decision.ReasonCode).
const (
	ReasonAnonymous              = "anonymous"
	ReasonSelf                   = "self"
	ReasonAdmin                  = "admin"
	ReasonOwner                  = "owner"
	ReasonRole                   = "role"
	ReasonUnknownOp              = "unknown-op"
	ReasonInternalOnly           = "internal-only"
	ReasonNoAccount              = "no-account"
	ReasonNotOwner               = "not-owner"
	ReasonNoRole                 = "no-role"
	ReasonOutOfScope             = "out-of-scope"
	ReasonAdminRequired          = "admin-required"
	ReasonServiceInfoUnavailable = "service-info-unavailable"
	ReasonNoRule                 = "no-rule"
	ReasonAccountDisabled        = "account-disabled"
	ReasonAccountDeleted         = "account-deleted"
	ReasonAuthzUnavailable       = "authz-unavailable"
	ReasonAutoRenew              = "auto-renew"
	ReasonAutoCorrect            = "auto-correct"
	ReasonAutoDiscover           = "auto-discover"
	ReasonSecretRotated          = "secret-rotated"
	ReasonInternalOp             = "internal-op"
)

// ReasonCodes are all the fixed reason words.
var ReasonCodes = []string{ReasonAnonymous, ReasonSelf, ReasonAdmin, ReasonOwner, ReasonRole, ReasonUnknownOp, ReasonInternalOnly, ReasonNoAccount, ReasonNotOwner, ReasonNoRole, ReasonOutOfScope, ReasonAdminRequired, ReasonServiceInfoUnavailable, ReasonNoRule, ReasonAccountDisabled, ReasonAccountDeleted, ReasonAuthzUnavailable, ReasonAutoRenew, ReasonAutoCorrect, ReasonAutoDiscover, ReasonSecretRotated, ReasonInternalOp}

// ServiceSelector selects the services a rule covers.
type ServiceSelector struct {
	Names     []string `json:"names"`      // empty = any
	Homes     []string `json:"homes"`      // service roots; empty = any
	Runtimes  []string `json:"runtimes"`   // systemd|docker|kube; empty = any
	PlainOnly bool     `json:"plain_only"` // only plain services
}

// Step is one step of a decision's trace: a catalog key (trace.*) and
// the values of its placeholders; access.explain hands the steps to the
// reader, who renders them in its language.
type Step struct {
	Key  string
	Args map[string]string
}

// NewStep builds a step from a key and name, value pairs.
func NewStep(key string, kv ...string) Step {
	st := Step{Key: key}
	if len(kv) > 0 {
		st.Args = make(map[string]string, len(kv)/2)
		for i := 0; i+1 < len(kv); i += 2 {
			st.Args[kv[i]] = kv[i+1]
		}
	}
	return st
}

// Selects reports whether the selector covers a service, and why not.
func (s ServiceSelector) Selects(f Facts) (bool, Step) {
	if len(s.Names) > 0 && !slices.Contains(s.Names, f.Name) {
		return false, NewStep("trace.name_not_selected", "service", f.Name)
	}
	if len(s.Homes) > 0 && !slices.Contains(s.Homes, f.Home) {
		return false, NewStep("trace.home_not_selected", "service", f.Name, "home", f.Home)
	}
	if len(s.Runtimes) > 0 && !slices.Contains(s.Runtimes, f.Runtime) {
		return false, NewStep("trace.runtime_not_selected", "service", f.Name, "runtime", f.Runtime)
	}
	if s.PlainOnly && !f.Plain {
		return false, notPlain(f)
	}
	return true, Step{}
}

// notPlain says why a service is not plain.
func notPlain(f Facts) Step {
	switch {
	case len(f.Grants) > 0:
		return NewStep("trace.not_plain.grants", "service", f.Name, "grants", strings.Join(f.Grants, ", "))
	case f.Origin != runtimes.OriginManaged:
		return NewStep("trace.not_plain.origin", "service", f.Name, "origin", f.Origin)
	case !runtimes.MayBePlain(f.Runtime):
		return NewStep("trace.not_plain.runtime", "service", f.Name, "runtime", f.Runtime)
	case f.Hardening != "strict":
		return NewStep("trace.not_plain.hardening", "service", f.Name, "hardening", f.Hardening)
	default:
		return NewStep("trace.not_plain.run_as", "service", f.Name, "user", f.RunUser, "group", f.RunGroup)
	}
}

func deny(code, rule, detail string) Decision {
	return Decision{Allow: false, Rule: rule, Detail: detail, ReasonCode: code}
}

// Evaluate decides a request against the versions in effect of the
// subject's roles and records each step (access.explain). Only
// control/app/authz calls it (archtest policy-entry).
func Evaluate(r Request, versions []Version) (Decision, []Step) {
	var trace []Step
	step := func(key string, kv ...string) { trace = append(trace, NewStep(key, kv...)) }
	class := r.Class
	if class < Anonymous || class > Internal {
		step("trace.unknown_op", "op", r.Op)
		return deny(ReasonUnknownOp, "builtin/deny", "unknown operation"), trace
	}
	step("trace.class", "class", class.String())
	switch class {
	case Internal:
		return deny(ReasonInternalOnly, "builtin/deny", r.Op+" is sent by the control service itself, never for an account"), trace
	case Anonymous:
		return Decision{Allow: true, Rule: "builtin/anonymous", Detail: "an entry form, before an account is known", Scope: ScopePublic, ReasonCode: ReasonAnonymous}, trace
	}
	if r.Subject.User == "" {
		step("trace.no_account")
		return deny(ReasonNoAccount, "builtin/deny", "requires a signed-in account"), trace
	}
	if class == Self {
		step("trace.self", "account", r.Subject.User)
		return Decision{Allow: true, Rule: "builtin/self", Detail: "acts on the caller itself", Scope: ScopeOwn, ReasonCode: ReasonSelf}, trace
	}
	if r.Subject.Admin() {
		step("trace.admin")
		return Decision{Allow: true, Rule: "builtin/admin", Detail: "admin", Scope: ScopeFull, ReasonCode: ReasonAdmin}, trace
	}
	own := owns(r.Subject, r.Resource)
	if class == OwnerOrAdmin {
		if own {
			step("trace.owner", "owner", r.Resource.Owner)
			return Decision{Allow: true, Rule: "builtin/owner", Detail: "own resource", Scope: ScopeOwn, ReasonCode: ReasonOwner}, trace
		}
		return deny(ReasonNotOwner, "builtin/deny", "requires admin or the owner"), trace
	}
	if len(r.Subject.Roles) == 0 {
		step("trace.no_role", "account", r.Subject.User)
		return deny(ReasonNoRole, "builtin/deny", "the account holds no role: only its own resources"), trace
	}
	step("trace.roles", "roles", strings.Join(r.Subject.Roles, ", "))
	switch class {
	case RoleRead:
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
					step("trace.rule_not_listing", "version", v.Label(), "rule", strconv.Itoa(i+1), "op", r.Op)
				}
			}
			if slices.ContainsFunc(v.Rules, func(ru Rule) bool { return ru.Lists(r.Op) }) {
				step("trace.listed", "version", v.Label(), "op", r.Op)
				return Decision{Allow: true, Rule: v.Label(), Detail: "a read listed by role " + v.Role, Scope: scope, ReasonCode: ReasonRole}, trace
			}
		}
		return deny(ReasonOutOfScope, "builtin/deny", "no role of "+strings.Join(r.Subject.Roles, ",")+" lists "+r.Op), trace
	case AdminOnly:
		return deny(ReasonAdminRequired, "builtin/deny", "requires admin"), trace
	case ServiceOp:
		return grants(r, versions, step), trace
	}
	return deny(ReasonNoRule, "builtin/deny", "no rule"), trace
}

// grants matches the rules of the subject's roles (their union) for a
// service operation: every service involved must be selected by one rule.
func grants(r Request, versions []Version, step func(string, ...string)) Decision {
	facts := targets(r.Resource)
	if len(facts) == 0 {
		return deny(ReasonServiceInfoUnavailable, "builtin/deny", "requires admin (no service facts to match a rule against)")
	}
	code, reason := ReasonNoRule, "no rule of roles "+strings.Join(r.Subject.Roles, ",")+" covers "+r.Op
	for _, v := range versions {
		if !slices.Contains(r.Subject.Roles, v.Role) {
			continue
		}
		for i, ru := range v.Rules {
			if !ru.CoversOp(r.Op) {
				step("trace.rule_not_covering", "version", v.Label(), "rule", strconv.Itoa(i+1), "op", r.Op)
				continue
			}
			ok, why := true, Step{}
			for _, f := range facts {
				if ok, why = ru.Selector.Selects(f); !ok {
					break
				}
			}
			if !ok {
				why.Args["version"], why.Args["rule"] = v.Label(), strconv.Itoa(i+1)
				step(why.Key, flat(why.Args)...)
				code, reason = ReasonOutOfScope, "no rule of roles "+strings.Join(r.Subject.Roles, ",")+" selects the services of "+r.Op
				continue
			}
			step("trace.rule_matches", "version", v.Label(), "rule", strconv.Itoa(i+1))
			return Decision{Allow: true, Rule: v.Label(), Detail: "permitted to role " + v.Role, Scope: ScopeOwn, ReasonCode: ReasonRole}
		}
	}
	return deny(code, "builtin/deny", reason)
}

// flat is a step's arguments as name, value pairs.
func flat(args map[string]string) []string {
	out := make([]string, 0, 2*len(args))
	for k, v := range args {
		out = append(out, k, v)
	}
	return out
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
