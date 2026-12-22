// Package policy is the control service's pure authorization algebra:
// orthogonal OpMeta, typed Kleene-K3 condition trees, explicit FieldSets,
// deny-wins Grant evaluation (across multiple touched AttrSets, any matched
// deny rejects the whole request while allow must satisfy every AttrSet), and
// polynomial-time attenuation (Covers).
//
// It has zero dependency on any business domain (services, hosts, etc.).
// Only control/app/authz may call Evaluate and Covers (archtest policy-entry).
package policy

import (
	"slices"
	"strconv"
	"strings"
)

// Built-in roles: admin is locked (expanded from AdminTemplate); member starts
// at MemberTemplate and may be edited, reset and rolled back like a custom role.
const (
	RoleAdmin  = "admin"
	RoleMember = "member"
)

// BuiltinRole reports whether name is a built-in role.
func BuiltinRole(name string) bool { return name == RoleAdmin || name == RoleMember }

// Subject is the account a request runs for.
type Subject struct {
	User   string            // account name ("" = not signed in)
	Roles  []string          // roles held by the account (from the snapshot)
	Host   string            // bound host user ("" = unbound)
	Groups []string          // identity groups the account belongs to
	Attrs  map[string]string // identity attributes of the account
	Root   bool              // local root: break-glass, rules do not apply
}

// Context is the request context a condition may read.
type Context struct {
	Now  int64
	Via  string
	Node string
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

// Resource is the business-agnostic target of a request as policy sees it.
// AttrSets are every resource state touched by the request (e.g. existing and
// proposed state on create/update, or every service in a multi-service plan);
// filled by the owning business module's loader. Policy never invents or
// interprets business-specific fields.
type Resource struct {
	Kind      string
	Name      string
	Owner    string // owning account
	AttrSets []map[string]string
	Revision  int64
}

// NoResource returns a resource representing no specific target.
func NoResource() Resource { return Resource{Kind: None} }

// SystemResource returns a host/system-wide resource with bound kind attribute.
func SystemResource() Resource {
	return Resource{Kind: System, AttrSets: []map[string]string{{"kind": System}}}
}

// KindResource returns an unnamed resource representing a whole kind.
func KindResource(kind string) Resource {
	if kind == "" || kind == None {
		return NoResource()
	}
	return Resource{Kind: kind, AttrSets: []map[string]string{{"kind": kind}}}
}

// NamedResource returns a resource with bound kind and name attributes.
func NamedResource(kind, name string) Resource {
	attrs := map[string]string{}
	if kind != "" && kind != None {
		attrs["kind"] = kind
	}
	if name != "" {
		attrs["name"] = name
	}
	var sets []map[string]string
	if len(attrs) > 0 {
		sets = []map[string]string{attrs}
	}
	return Resource{Kind: kind, Name: name, AttrSets: sets}
}

// OwnedResource returns a resource owned by an account.
func OwnedResource(kind, name, owner string) Resource {
	r := NamedResource(kind, name)
	r.Owner = owner
	if owner != "" {
		r.ensureAttr()["owner"] = owner
	}
	return r
}

// BindServiceAttrs copies service facts onto r. Service is the current
// record; Proposed is the contract a create or update would install;
// Services holds every service a multi-service request touches.
func (r *Resource) BindServiceAttrs(service, proposed map[string]string, services []map[string]string) {
	switch {
	case len(services) > 0:
		r.AttrSets = services
	case service != nil && proposed != nil:
		r.AttrSets = []map[string]string{service, proposed}
	case proposed != nil:
		r.AttrSets = []map[string]string{proposed}
	case service != nil:
		r.AttrSets = []map[string]string{service}
	}
}

// WithAttrs returns a resource carrying explicit attribute sets (e.g. existing
// and proposed state for create/update checks).
func WithAttrs(kind, name string, attrSets ...map[string]string) Resource {
	return Resource{Kind: kind, Name: name, AttrSets: attrSets}
}

func (r *Resource) ensureAttr() map[string]string {
	if len(r.AttrSets) == 0 {
		r.AttrSets = []map[string]string{{}}
	}
	return r.AttrSets[0]
}

// Target names the resource as the audit records it: "kind:name", the kind
// alone for an unnamed one, "" for a request about nothing.
func (r Resource) Target() string {
	switch {
	case r.Kind == "" || r.Kind == None:
		return ""
	case r.Name == "":
		return r.Kind
	}
	return r.Kind + ":" + r.Name
}

// Request is one authorization decision to make.
type Request struct {
	Subject  Subject
	Op       string
	Meta     OpMeta
	Resource Resource
	Context  Context
	// Collection is a list request with no item attributes yet: resource.*
	// evaluates to TriUnknown while subject.* and context.* evaluate normally.
	Collection bool
}

// Decision is the answer, with the rule that decided and explicit FieldSet.
type Decision struct {
	Allow      bool
	Rule       string
	Detail     string
	ReasonCode string
	Roles      []string
	Revision   int64
	Fields     FieldSet
	// ExpiresAt is the earliest upcoming grant transition timestamp (0 = none).
	ExpiresAt int64
}

// Fixed decision reason words (Decision.ReasonCode).
const (
	ReasonAnonymous        = "anonymous"
	ReasonSelf             = "self"
	ReasonAdmin            = "admin"
	ReasonOwner            = "owner"
	ReasonRole             = "role"
	ReasonUnknownOp        = "unknown-op"
	ReasonInternalOnly     = "internal-only"
	ReasonNoAccount        = "no-account"
	ReasonNotOwner         = "not-owner"
	ReasonNoRole           = "no-role"
	ReasonOutOfScope       = "out-of-scope"
	ReasonAdminRequired    = "admin-required"
	ReasonNoRule           = "no-rule"
	ReasonDenied           = "denied"
	ReasonAccountDisabled  = "account-disabled"
	ReasonAccountDeleted   = "account-deleted"
	ReasonAuthzUnavailable = "authz-unavailable"
	ReasonAutoRenew        = "auto-renew"
	ReasonAutoCorrect      = "auto-correct"
	ReasonAutoDiscover     = "auto-discover"
	ReasonSecretRotated    = "secret-rotated"
	ReasonInternalOp       = "internal-op"
)

// ReasonCodes are all fixed reason words.
var ReasonCodes = []string{ReasonAnonymous, ReasonSelf, ReasonAdmin, ReasonOwner, ReasonRole, ReasonUnknownOp, ReasonInternalOnly, ReasonNoAccount, ReasonNotOwner, ReasonNoRole, ReasonOutOfScope, ReasonAdminRequired, ReasonNoRule, ReasonDenied, ReasonAccountDisabled, ReasonAccountDeleted, ReasonAuthzUnavailable, ReasonAutoRenew, ReasonAutoCorrect, ReasonAutoDiscover, ReasonSecretRotated, ReasonInternalOp}

// Step is one step of a decision's trace: a catalog key (trace.*) and args.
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

func deny(code, rule, detail string) Decision {
	return Decision{Allow: false, Rule: rule, Detail: detail, ReasonCode: code}
}

// Evaluate decides a request against the subject's active grants and records
// each step for access.explain. Only control/app/authz calls it (archtest).
func Evaluate(r Request, held []Grant) (Decision, []Step) {
	var trace []Step
	step := func(key string, kv ...string) { trace = append(trace, NewStep(key, kv...)) }
	if !r.Meta.Valid() {
		step("trace.unknown_op", "op", r.Op)
		return deny(ReasonUnknownOp, "builtin/deny", "unknown operation"), trace
	}
	step("trace.class", "class", r.Meta.Mode.String())
	switch r.Meta.Mode {
	case ModeInternal:
		return deny(ReasonInternalOnly, "builtin/deny", r.Op+" is sent by the control service itself, never for an account"), trace
	case ModeAnonymous:
		return Decision{Allow: true, Rule: "builtin/anonymous", Detail: "an entry form, before an account is known", ReasonCode: ReasonAnonymous, Fields: AllFields()}, trace
	}
	if r.Subject.User == "" {
		step("trace.no_account")
		return deny(ReasonNoAccount, "builtin/deny", "requires a signed-in account"), trace
	}
	if r.Meta.Mode == ModeSelf {
		step("trace.self", "account", r.Subject.User)
		return Decision{Allow: true, Rule: "builtin/self", Detail: "acts on the caller itself", ReasonCode: ReasonSelf, Fields: AllFields()}, trace
	}
	if r.Subject.Root {
		step("trace.admin")
		return Decision{Allow: true, Rule: "builtin/root", Detail: "local root", ReasonCode: ReasonAdmin, Fields: AllFields()}, trace
	}
	held = applicable(r.Subject, held)
	if r.Meta.OwnerRelation && owns(r.Subject, r.Resource) {
		if d, denied := matchGrantsOnly(r, held, step, true); denied {
			return d, trace
		}
		step("trace.owner", "owner", r.Resource.Owner)
		return Decision{Allow: true, Rule: "builtin/owner", Detail: "own resource", ReasonCode: ReasonOwner, Fields: AllFields()}, trace
	}
	if len(held) == 0 && len(r.Subject.Roles) == 0 {
		step("trace.no_role", "account", r.Subject.User)
		if r.Meta.OwnerRelation {
			return deny(ReasonNotOwner, "builtin/deny", "requires the owner or a grant"), trace
		}
		return deny(ReasonNoRole, "builtin/deny", "the account holds no grant: only its own resources"), trace
	}
	if len(r.Subject.Roles) > 0 {
		step("trace.roles", "roles", strings.Join(r.Subject.Roles, ", "))
	}
	d, _ := matchGrantsOnly(r, held, step, false)
	if !d.Allow && d.ReasonCode != ReasonDenied && r.Meta.OwnerRelation {
		return deny(ReasonNotOwner, "builtin/deny", "requires the owner or a grant"), trace
	}
	return d, trace
}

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

func matchGrantsOnly(r Request, held []Grant, step func(string, ...string), denyOnly bool) (Decision, bool) {
	code, reason := ReasonNoRule, "no grant covers "+r.Op
	if r.Meta.ExplicitOnly {
		code, reason = ReasonOutOfScope, "no grant lists "+r.Op
	}
	var allow *Decision
	var fields FieldSet
	hasAllow := false
	for _, g := range held {
		label := g.Label()
		for i, ru := range g.Rules {
			if !ruleMatchesOp(ru, r.Op, r.Meta) {
				step("trace.rule_not_covering", "version", label, "rule", strconv.Itoa(i+1), "op", r.Op)
				continue
			}
			fits, why := ruleFits(r, ru)
			if !fits {
				if why.Key != "" {
					why.Args = withRule(why.Args, label, i+1)
					step(why.Key, flat(why.Args)...)
				}
				code, reason = ReasonOutOfScope, "no grant selects the resources of "+r.Op
				continue
			}
			if ru.Effect == EffectDeny {
				step("trace.rule_matches", "version", label, "rule", strconv.Itoa(i+1))
				return deny(ReasonDenied, label, "denied by "+label), true
			}
			if denyOnly {
				continue
			}
			rf := ru.FieldSet()
			if !hasAllow {
				fields = rf
				hasAllow = true
			} else {
				fields = fields.Union(rf)
			}
			if allow == nil {
				step("trace.rule_matches", "version", label, "rule", strconv.Itoa(i+1))
				d := Decision{Allow: true, Rule: label, Detail: "permitted by " + label, ReasonCode: ReasonRole}
				allow = &d
			}
		}
	}
	if allow != nil {
		allow.Fields = fields
		return *allow, false
	}
	return deny(code, "builtin/deny", reason), false
}

func ruleFits(r Request, ru Rule) (bool, Step) {
	if len(ru.When) == 0 {
		return true, Step{}
	}
	for _, c := range ru.When {
		if hasDisallowedNodeOp(c) {
			// Legacy invalid context.node operator fails closed by effect:
			// allow rules never match (even in collection mode); deny rules
			// always match so a malformed deny can never be bypassed.
			if ru.Effect == EffectDeny {
				return true, Step{}
			}
			return false, NewStep("trace.when_not_held")
		}
	}
	if r.Collection {
		for _, c := range ru.When {
			st := c.EvalCollection(r)
			if ru.Effect == EffectDeny {
				// Only a deny that is definitely true without item facts closes the whole collection.
				if st != TriTrue {
					return false, NewStep("trace.when_not_held")
				}
			} else {
				// Allow opens the collection unless it is definitely false.
				if st == TriFalse {
					return false, NewStep("trace.when_not_held")
				}
			}
		}
		return true, Step{}
	}
	sets := r.Resource.AttrSets
	if len(sets) == 0 {
		return false, NewStep("trace.when_not_held")
	}
	if ru.Effect == EffectDeny {
		// Existential quantifier for deny: if ANY single touched AttrSet holds
		// every condition in ru.When (all conditions within the same AttrSet),
		// the deny rule matches and rejects the whole request.
		for _, attrs := range sets {
			if whenHoldsAll(r, attrs, ru.When) {
				return true, Step{}
			}
		}
		return false, NewStep("trace.when_not_held")
	}
	// Universal quantifier for allow: EVERY touched AttrSet must hold every
	// condition in ru.When.
	for _, attrs := range sets {
		if !whenHoldsAll(r, attrs, ru.When) {
			return false, NewStep("trace.when_not_held")
		}
	}
	return true, Step{}
}

func whenHoldsAll(r Request, attrs map[string]string, when []Cond) bool {
	for _, c := range when {
		if !c.Holds(r, attrs) {
			return false
		}
	}
	return true
}

func withRule(args map[string]string, label string, rule int) map[string]string {
	if args == nil {
		args = map[string]string{}
	}
	args["version"], args["rule"] = label, strconv.Itoa(rule)
	return args
}

func flat(args map[string]string) []string {
	out := make([]string, 0, 2*len(args))
	for k, v := range args {
		out = append(out, k, v)
	}
	return out
}

func owns(s Subject, res Resource) bool {
	return res.Owner != "" && res.Owner == s.User
}
