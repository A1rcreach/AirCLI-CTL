package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Role is a role: the built-in admin (locked, no versions) and user
// (versioned, with a managed template), or a custom role. Current is the
// version in effect (0 for admin).
type Role struct {
	Name      string
	Builtin   bool
	Note      string
	Current   int64
	CreatedBy string
	CreatedAt int64
}

// Sources of a role version.
const (
	SourceManaged  = "managed"  // the managed template a fresh database starts member with
	SourceEdit     = "edit"     // written by an administrator (create, edit)
	SourceReset    = "reset"    // the managed template published again (user only)
	SourceRollback = "rollback" // a copy of an earlier version
)

// Version is one immutable version of a role's rules. A change appends a
// version and moves the role's pointer; versions are never rewritten.
type Version struct {
	Role    string
	Version int64
	Rules   []Rule
	Digest  string // Digest(Rules)
	Source  string
	// TemplateDigest is the digest of the managed template when the
	// version was written (user only; "" for custom roles).
	TemplateDigest string
	CreatedBy      string
	CreatedAt      int64
}

// Effects of a rule.
const (
	EffectAllow = "allow"
	EffectDeny  = "deny"
)

// Rule is one grant of operations: public reads, and service operations
// on the resources the selector covers (an empty selector covers the
// whole resource kind of the operation). Effect is allow or deny.
type Rule struct {
	Effect   string   `json:"effect"`
	Ops      []string `json:"ops"` // exact op names, or a "service.*" style prefix wildcard of service operations
	Selector Selector `json:"selector"`
}

// Lists reports whether the rule names op exactly (how a public read is
// permitted: a wildcard never covers one).
func (r Rule) Lists(op string) bool { return slices.Contains(r.Ops, op) }

// CoversOp reports whether the rule names the service operation op, by
// name or by a wildcard.
func (r Rule) CoversOp(op string) bool {
	for _, o := range r.Ops {
		if o == op || wildcard(o, op) {
			return true
		}
	}
	return false
}

func wildcard(pattern, op string) bool {
	prefix, ok := strings.CutSuffix(pattern, "*")
	return ok && strings.HasSuffix(prefix, ".") && strings.HasPrefix(op, prefix) && len(op) > len(prefix)
}

// Label is the rule a decision by the version names: role/<name>@<version>.
func (v Version) Label() string { return fmt.Sprintf("role/%s@%d", v.Role, v.Version) }

// Selector narrows a rule to resources of one kind whose attributes
// equal the listed values. An empty selector covers the whole resource
// kind of the operation.
type Selector struct {
	Kind  string              `json:"kind,omitempty"`
	Attrs map[string][]string `json:"attrs,omitempty"`
}

// Empty reports whether the selector narrows nothing.
func (s Selector) Empty() bool {
	return s.Kind == "" && len(s.Attrs) == 0
}

// Canonical is the canonical form of rules: every list sorted without
// duplicates, the rules sorted by their JSON and without duplicates.
// Equal canonical forms mean equal permissions of the same form.
func Canonical(rules []Rule) []Rule {
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		out = append(out, Rule{Effect: r.Effect, Ops: set(r.Ops), Selector: canonSel(r.Selector)})
	}
	slices.SortFunc(out, func(a, b Rule) int { return strings.Compare(key(a), key(b)) })
	return slices.CompactFunc(out, func(a, b Rule) bool { return key(a) == key(b) })
}

func canonSel(s Selector) Selector {
	if s.Empty() {
		return Selector{}
	}
	out := Selector{Kind: s.Kind}
	if len(s.Attrs) > 0 {
		out.Attrs = make(map[string][]string, len(s.Attrs))
		for k, vs := range s.Attrs {
			out.Attrs[k] = set(vs)
		}
	}
	return out
}

func key(r Rule) string {
	b, _ := json.Marshal(r)
	return string(b)
}

func set(in []string) []string {
	out := append([]string{}, in...)
	slices.Sort(out)
	return slices.Compact(out)
}

// Digest is the sha256 (hex) of the canonical rules' JSON.
func Digest(rules []Rule) string {
	b, _ := json.Marshal(Canonical(rules))
	return sha256hex.Sum(b)
}

// memberTemplateOps is the managed template of the built-in role member: every
// public read, listed explicitly (archtest keeps it equal to the public
// reads of the operation table), and nothing else.
var memberTemplateOps = []string{
	"cert.list", "cert.show",
	"gateway.site.list", "gateway.status",
	"group.list",
	"reconcile.plan", "reconcile.status",
	"runtime.list",
	"service.builtin.list", "service.export", "service.list", "service.logs", "service.show", "service.stats", "service.status",
	"service.template.list",
	"service.compose.history",
	"service.ext.docker.backup.list", "service.ext.docker.compose.show", "service.ext.docker.image.check",
	"service.ext.docker.logs.export", "service.ext.docker.top",
	"service.ext.kube.history", "service.ext.kube.hpa", "service.ext.kube.pods", "service.ext.kube.related",
	"sshd.show",
	"system.events", "system.health", "system.status",
	"host_user.list", "host_user.show",
}

// MemberTemplate is the managed template of the built-in role member.
func MemberTemplate() []Rule {
	return Canonical([]Rule{{Effect: EffectAllow, Ops: memberTemplateOps}})
}

// Limits of a role version.
const (
	MaxRules   = 32
	MaxRuleOps = 64
)

// CheckRules checks that rules may be a role's: every rule names an
// effect; every op exists and is a public read or a service operation; a
// wildcard selects service operations only (public reads are listed by
// name) and must select one; a selector narrows service operations only,
// so a rule that carries one names no public read; a selector matches
// attribute values exactly, so it holds no pattern. Self operations act
// on the calling account and are never part of a role; admin-only,
// internal and entry operations never are either (whatever a stored rule
// says, Evaluate decides them by class first).
func CheckRules(classes map[string]Class, rules []Rule) error {
	if len(rules) > MaxRules {
		return fault.User(fault.Invalid, "err.detail.access.role_too_many_rules", map[string]string{"max": fmt.Sprint(MaxRules)}, "at most %d rules", MaxRules)
	}
	for i, r := range rules {
		n := fmt.Sprint(i + 1)
		if r.Effect != EffectAllow && r.Effect != EffectDeny {
			return fault.User(fault.Invalid, "err.detail.access.role_rule_effect", map[string]string{"rule": n}, "rule %d: effect must be allow or deny", i+1)
		}
		if len(r.Ops) == 0 || len(r.Ops) > MaxRuleOps {
			return fault.User(fault.Invalid, "err.detail.access.role_rule_ops", map[string]string{"rule": n, "max": fmt.Sprint(MaxRuleOps)}, "rule %d: 1..%d operations required", i+1, MaxRuleOps)
		}
		for _, op := range r.Ops {
			if err := checkOp(classes, op, !r.Selector.Empty()); err != nil {
				return err
			}
		}
		if err := checkSelector(r.Selector); err != nil {
			return err
		}
	}
	return nil
}

func checkSelector(s Selector) error {
	if s.Kind != "" && (strings.ContainsAny(s.Kind, "*?[]") || strings.TrimSpace(s.Kind) != s.Kind) {
		return fault.User(fault.Invalid, "err.detail.access.selector_kind", map[string]string{"kind": s.Kind}, "selector kind %q: a selector matches kinds exactly (no patterns, no empty entries)", s.Kind)
	}
	for k, vs := range s.Attrs {
		if k == "" || strings.ContainsAny(k, "*?[]") {
			return fault.User(fault.Invalid, "err.detail.access.selector_attribute", map[string]string{"attr": k}, "selector attribute %q: a selector matches attributes exactly (no patterns, no empty entries)", k)
		}
		if len(vs) == 0 {
			return fault.User(fault.Invalid, "err.detail.access.selector_attribute_empty", map[string]string{"attr": k}, "selector attribute %q: at least one value", k)
		}
		for _, n := range vs {
			if n == "" || strings.ContainsAny(n, "*?[]") {
				return fault.User(fault.Invalid, "err.detail.access.selector_entry", map[string]string{"entry": n}, "selector entry %q: a selector matches attribute values exactly (no patterns, no empty entries)", n)
			}
		}
	}
	return nil
}

func checkOp(classes map[string]Class, op string, selector bool) error {
	if prefix, ok := strings.CutSuffix(op, "*"); ok {
		if !strings.HasSuffix(prefix, ".") {
			return fault.User(fault.Invalid, "err.detail.access.role_wildcard", map[string]string{"op": op}, "%s: a wildcard is a prefix ending in \".*\"", op)
		}
		for o, c := range classes {
			if wildcard(op, o) && c == ServiceOp {
				return nil
			}
		}
		return fault.User(fault.Invalid, "err.detail.access.role_wildcard_empty", map[string]string{"op": op}, "%s selects no service operation (a wildcard never covers public reads: list them by name)", op)
	}
	c, ok := classes[op]
	switch {
	case !ok:
		return fault.User(fault.Invalid, "err.detail.access.role_unknown_operation", map[string]string{"op": op}, "unknown operation %s", op)
	case c == Self:
		return fault.User(fault.Invalid, "err.detail.access.role_self_operation", map[string]string{"op": op}, "%s acts only on the calling account (class self): it is never part of a role", op)
	case !c.Delegable():
		return fault.User(fault.Invalid, "err.detail.access.role_class", map[string]string{"op": op, "class": fmt.Sprint(c)}, "%s is class %s: only public reads and service operations can be part of a role", op, c)
	case selector && c == RoleRead:
		return fault.User(fault.Invalid, "err.detail.access.role_public_read_selector", map[string]string{"op": op}, "%s is a public read: a selector narrows service operations only, put it in a rule without one", op)
	}
	return nil
}

// The states of the notice that user's managed template changed.
const (
	TemplatePending   = "pending"   // announced, nobody decided yet
	TemplateDismissed = "dismissed" // an administrator ignored this template
	TemplateAdopted   = "adopted"   // user was reset to this template
)

// TemplateNotice is the notice that user's managed template changed: the
// new template's digest, the version in effect when it was noticed, the
// ops a reset adds and drops, and the decision on it.
type TemplateNotice struct {
	Digest    string
	Version   int64
	Added     []string
	Dropped   []string
	State     string
	DecidedBy string
	DecidedAt int64
}
