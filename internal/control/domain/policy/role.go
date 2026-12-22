package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Role is a role: the built-in admin (locked, no stored versions) and member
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
	SourceReset    = "reset"    // the managed template published again (member only)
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
	// version was written (member only; "" for custom roles).
	TemplateDigest string
	CreatedBy      string
	CreatedAt      int64
}

// Effects of a rule.
const (
	EffectAllow = "allow"
	EffectDeny  = "deny"
)

// Rule is one authorization rule using a single typed condition list (When).
// Effect is allow or deny. Fields, when non-empty, restricts the result fields
// an allow grants; empty means unrestricted (AllFields).
type Rule struct {
	Effect string   `json:"effect"`
	Ops    []string `json:"ops"`
	When   []Cond   `json:"when,omitempty"`
	Fields []string `json:"fields,omitempty"`
}

// FieldSet returns the explicit FieldSet representation of r.Fields.
func (r Rule) FieldSet() FieldSet {
	return FieldSetFromRule(r.Fields)
}

// Lists reports whether the rule names op exactly (no wildcard).
func (r Rule) Lists(op string) bool { return slices.Contains(r.Ops, op) }

// CoversOp reports whether the rule names op directly or by prefix wildcard.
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

// Label is the rule label a decision names: role/<name>@<version>.
func (v Version) Label() string { return fmt.Sprintf("role/%s@%d", v.Role, v.Version) }

// Canonical returns the sorted, deduplicated canonical form of rules.
func Canonical(rules []Rule) []Rule {
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		cr := Rule{Effect: r.Effect, Ops: set(r.Ops)}
		if len(r.Fields) > 0 {
			cr.Fields = set(r.Fields)
		}
		for _, c := range r.When {
			cr.When = append(cr.When, canonCond(c))
		}
		out = append(out, cr)
	}
	slices.SortFunc(out, func(a, b Rule) int { return strings.Compare(key(a), key(b)) })
	return slices.CompactFunc(out, func(a, b Rule) bool { return key(a) == key(b) })
}

func key(r Rule) string {
	b, _ := json.Marshal(r)
	return string(b)
}

func set(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := append([]string{}, in...)
	slices.Sort(out)
	return slices.Compact(out)
}

// Digest is the sha256 (hex) of the canonical rules' JSON.
func Digest(rules []Rule) string {
	b, _ := json.Marshal(Canonical(rules))
	return sha256hex.Sum(b)
}

// memberTemplateOps is the managed template of the built-in role member:
// every explicit-only public read, listed explicitly, and nothing else.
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
	"host_user.list",
}

// memberHostUserFields are the public fields of host_user.show: capability
// view fields are public; SSH keys stay with a grant that explicitly
// includes "keys".
var memberHostUserFields = []string{
	"name", "uid", "kind", "manageable", "login", "shell", "disabled",
	"can_shell", "can_sudo", "can_keys", "can_join_group",
	"deny", "sudo_deny", "keys_deny", "groups",
}

// MemberTemplate is the managed template of the built-in role member.
func MemberTemplate() []Rule {
	return Canonical([]Rule{
		{Effect: EffectAllow, Ops: memberTemplateOps},
		{Effect: EffectAllow, Ops: []string{"host_user.show"}, Fields: memberHostUserFields},
	})
}

// AdminTemplate is the locked template of the built-in role admin: every
// delegable operation of metas, listed explicitly.
func AdminTemplate(metas map[string]OpMeta) []Rule {
	var ops []string
	for op, m := range metas {
		if m.Delegable() {
			ops = append(ops, op)
		}
	}
	slices.Sort(ops)
	var rules []Rule
	for len(ops) > 0 {
		n := min(MaxRuleOps, len(ops))
		rules = append(rules, Rule{Effect: EffectAllow, Ops: ops[:n]})
		ops = ops[n:]
	}
	return Canonical(rules)
}

// Limits of a role version.
const (
	MaxRules   = 256
	MaxRuleOps = 128
)

// CheckRules validates rules against the operation metadata table and declared
// result-field table.
func CheckRules(metas map[string]OpMeta, rules []Rule, fields map[string][]string) error {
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
			if err := checkOp(metas, op); err != nil {
				return fault.User(fault.Invalid, "err.detail.access.rule_d_w", map[string]string{"n": fmt.Sprint(i + 1)}, "rule %d: %v", i+1, err)
			}
		}
		for _, c := range r.When {
			if err := CheckCond(c); err != nil {
				return fault.User(fault.Invalid, "err.detail.access.rule_d_w", map[string]string{"n": fmt.Sprint(i + 1)}, "rule %d: %v", i+1, err)
			}
		}
		for _, f := range r.Fields {
			if f == "" || strings.ContainsAny(f, "*?[]") {
				return fault.User(fault.Invalid, "err.detail.access.rule_d_invalid_field_q", map[string]string{"n": fmt.Sprint(i + 1), "value": fmt.Sprint(f)}, "rule %d: invalid field %q", i+1, f)
			}
		}
		if err := checkFields(metas, r, fields); err != nil {
			return fault.User(fault.Invalid, "err.detail.access.rule_d_w", map[string]string{"n": fmt.Sprint(i + 1)}, "rule %d: %v", i+1, err)
		}
	}
	return nil
}

func checkFields(metas map[string]OpMeta, r Rule, fields map[string][]string) error {
	if len(r.Fields) == 0 || fields == nil {
		return nil
	}
	for _, op := range expandOps(metas, r.Ops) {
		declared, ok := fields[op]
		if !ok || len(declared) == 0 {
			return fault.User(fault.Invalid, "err.detail.access.s_declares_no_crop_fields", map[string]string{"value": fmt.Sprint(op)}, "%s declares no crop fields", op)
		}
		for _, f := range r.Fields {
			if !slices.Contains(declared, f) {
				return fault.User(fault.Invalid, "err.detail.access.s_has_no_field_q", map[string]string{"op": fmt.Sprint(op), "field": fmt.Sprint(f)}, "%s has no field %q", op, f)
			}
		}
	}
	return nil
}

func checkOp(metas map[string]OpMeta, op string) error {
	if prefix, ok := strings.CutSuffix(op, "*"); ok {
		if !strings.HasSuffix(prefix, ".") {
			return fault.User(fault.Invalid, "err.detail.access.role_wildcard", map[string]string{"op": op}, "%s: a wildcard is a prefix ending in \".*\"", op)
		}
		for o, m := range metas {
			if wildcard(op, o) && m.Delegable() && !m.ExplicitOnly {
				return nil
			}
		}
		return fault.User(fault.Invalid, "err.detail.access.s_selects_no_delegable_operation_explicit_only_reads", map[string]string{"value": fmt.Sprint(op)}, "%s selects no delegable operation (explicit-only reads must be listed by name)", op)
	}
	m, ok := metas[op]
	switch {
	case !ok:
		return fault.User(fault.Invalid, "err.detail.access.role_unknown_operation", map[string]string{"op": op}, "unknown operation %s", op)
	case m.Mode == ModeSelf:
		return fault.User(fault.Invalid, "err.detail.access.s_acts_only_on_the_calling_account_mode", map[string]string{"value": fmt.Sprint(op)}, "%s acts only on the calling account (mode self): it is never part of a grant", op)
	case !m.Delegable():
		return fault.User(fault.Invalid, "err.detail.access.s_has_mode_s_only_authorized_operations_can", map[string]string{"op": fmt.Sprint(op), "mode": fmt.Sprint(m.Mode)}, "%s has mode %s: only authorized operations can be part of a grant", op, m.Mode)
	}
	return nil
}

// States of the notice that member's managed template changed.
const (
	TemplatePending   = "pending"
	TemplateDismissed = "dismissed"
	TemplateAdopted   = "adopted"
)

// TemplateNotice records a change to member's managed template.
type TemplateNotice struct {
	Digest    string
	Version   int64
	Added     []string
	Dropped   []string
	State     string
	DecidedBy string
	DecidedAt int64
}
