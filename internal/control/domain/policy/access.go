// Package policy is the control service's authorization: who may perform
// which operation on what (refactor-plan T-08: every account request is
// decided here, the host agent only checks the link). Built-in classes
// short-circuit first; remaining decisions match the account's active
// grants. A deny that matches overrides an allow. Pure: the caller loads
// the grants and the facts of the target.
package policy

import (
	"slices"
	"strconv"
	"strings"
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
	// AttrSets are the attribute maps a selector matches. The business
	// loader fills them; Evaluate compares them by equality.
	AttrSets []map[string]string
	Revision int64
}

// FactAttrs is the attribute map of one service's facts: name, home,
// runtime and whether it is plain. The service loader writes these onto
// the resource; policy matches them as ordinary attributes.
func FactAttrs(f Facts) map[string]string {
	plain := "false"
	if f.Plain {
		plain = "true"
	}
	return map[string]string{"name": f.Name, "home": f.Home, "runtime": f.Runtime, "plain": plain}
}

// BindServiceAttrs fills AttrSets from the service facts already on the
// resource.
func (r *Resource) BindServiceAttrs() {
	r.AttrSets = nil
	for _, f := range targets(*r) {
		r.AttrSets = append(r.AttrSets, FactAttrs(f))
	}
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
	ReasonDenied                 = "denied"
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
var ReasonCodes = []string{ReasonAnonymous, ReasonSelf, ReasonAdmin, ReasonOwner, ReasonRole, ReasonUnknownOp, ReasonInternalOnly, ReasonNoAccount, ReasonNotOwner, ReasonNoRole, ReasonOutOfScope, ReasonAdminRequired, ReasonServiceInfoUnavailable, ReasonNoRule, ReasonDenied, ReasonAccountDisabled, ReasonAccountDeleted, ReasonAuthzUnavailable, ReasonAutoRenew, ReasonAutoCorrect, ReasonAutoDiscover, ReasonSecretRotated, ReasonInternalOp}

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

// Selects reports whether the selector covers one resource attribute
// set, and why not. Matching is equality: every listed attribute must
// be present and equal to one of the listed values.
func (s Selector) Selects(kind string, attrs map[string]string) (bool, Step) {
	if s.Kind != "" && s.Kind != kind {
		return false, NewStep("trace.kind_not_selected", "kind", kind)
	}
	for key, want := range s.Attrs {
		got := attrs[key]
		if !slices.Contains(want, got) {
			return false, NewStep("trace.attr_not_selected", "attr", key, "value", got)
		}
	}
	return true, Step{}
}

func deny(code, rule, detail string) Decision {
	return Decision{Allow: false, Rule: rule, Detail: detail, ReasonCode: code}
}

// Evaluate decides a request against the subject's active grants and
// records each step (access.explain). Only control/app/authz calls it
// (archtest policy-entry). Expired grants must already have been
// dropped by the caller.
func Evaluate(r Request, held []Grant) (Decision, []Step) {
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
	held = applicable(r.Subject, held)
	if len(held) == 0 && len(r.Subject.Roles) == 0 {
		step("trace.no_role", "account", r.Subject.User)
		return deny(ReasonNoRole, "builtin/deny", "the account holds no grant: only its own resources"), trace
	}
	if len(r.Subject.Roles) > 0 {
		step("trace.roles", "roles", strings.Join(r.Subject.Roles, ", "))
	}
	switch class {
	case RoleRead:
		scope := ScopePublic
		if own {
			scope = ScopeOwn
		}
		return matchReads(r, held, scope, step), trace
	case AdminOnly:
		return deny(ReasonAdminRequired, "builtin/deny", "requires admin"), trace
	case ServiceOp:
		return matchServices(r, held, step), trace
	}
	return deny(ReasonNoRule, "builtin/deny", "no rule"), trace
}

// applicable keeps the grants that belong to this subject: a role grant
// only when the subject holds that role, and any grant only when its
// account is empty or is the subject.
func applicable(s Subject, held []Grant) []Grant {
	out := make([]Grant, 0, len(held))
	for _, g := range held {
		if g.Account != "" && g.Account != s.User {
			continue
		}
		if g.Source == GrantRole && g.Role != "" && !slices.Contains(s.Roles, g.Role) {
			continue
		}
		out = append(out, g)
	}
	return out
}

func matchReads(r Request, held []Grant, scope Scope, step func(string, ...string)) Decision {
	var allow *Decision
	for _, g := range held {
		label := g.Label()
		for i, ru := range g.Rules {
			if !ru.Lists(r.Op) {
				step("trace.rule_not_listing", "version", label, "rule", strconv.Itoa(i+1), "op", r.Op)
				continue
			}
			if ru.Effect == EffectDeny {
				step("trace.listed", "version", label, "op", r.Op)
				return deny(ReasonDenied, label, "denied by "+label)
			}
			if allow == nil {
				step("trace.listed", "version", label, "op", r.Op)
				d := Decision{Allow: true, Rule: label, Detail: "a read listed by " + label, Scope: scope, ReasonCode: ReasonRole}
				allow = &d
			}
		}
	}
	if allow != nil {
		return *allow
	}
	return deny(ReasonOutOfScope, "builtin/deny", "no grant lists "+r.Op)
}

// matchServices matches grants for a service operation: every involved
// resource must be selected by one rule. A matching deny overrides any
// matching allow.
func matchServices(r Request, held []Grant, step func(string, ...string)) Decision {
	sets := r.Resource.AttrSets
	if len(sets) == 0 {
		r.Resource.BindServiceAttrs()
		sets = r.Resource.AttrSets
	}
	if len(sets) == 0 {
		return deny(ReasonServiceInfoUnavailable, "builtin/deny", "requires admin (no service facts to match a rule against)")
	}
	code, reason := ReasonNoRule, "no grant covers "+r.Op
	var allow *Decision
	for _, g := range held {
		label := g.Label()
		for i, ru := range g.Rules {
			if !ru.CoversOp(r.Op) {
				step("trace.rule_not_covering", "version", label, "rule", strconv.Itoa(i+1), "op", r.Op)
				continue
			}
			ok, why := true, Step{}
			for _, attrs := range sets {
				if ok, why = ru.Selector.Selects(r.Resource.Kind, attrs); !ok {
					break
				}
			}
			if !ok {
				if why.Args == nil {
					why.Args = map[string]string{}
				}
				why.Args["version"], why.Args["rule"] = label, strconv.Itoa(i+1)
				step(why.Key, flat(why.Args)...)
				code, reason = ReasonOutOfScope, "no grant selects the resources of "+r.Op
				continue
			}
			if ru.Effect == EffectDeny {
				step("trace.rule_matches", "version", label, "rule", strconv.Itoa(i+1))
				return deny(ReasonDenied, label, "denied by "+label)
			}
			if allow == nil {
				step("trace.rule_matches", "version", label, "rule", strconv.Itoa(i+1))
				d := Decision{Allow: true, Rule: label, Detail: "permitted by " + label, Scope: ScopeOwn, ReasonCode: ReasonRole}
				allow = &d
			}
		}
	}
	if allow != nil {
		return *allow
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
