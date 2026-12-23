package authz

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Stable machine-readable reason codes carried in audit logs, API decisions,
// and i18n keys ("reason.<code>").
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

// ReasonCodes enumerates every control-plane authorization reason code for
// contract generation (tools/apigen) and i18n reachability verification.
var ReasonCodes = []string{
	ReasonAnonymous, ReasonSelf, ReasonAdmin, ReasonOwner, ReasonRole,
	ReasonUnknownOp, ReasonInternalOnly, ReasonNoAccount, ReasonNotOwner,
	ReasonNoRole, ReasonNoRule, ReasonDenied, ReasonAccountDisabled,
	ReasonAccountDeleted, ReasonAuthzUnavailable, ReasonAutoRenew,
	ReasonAutoCorrect, ReasonAutoDiscover, ReasonSecretRotated, ReasonInternalOp,
}

// RuleMatchesOp reports whether an air-kit rule action pattern matches op,
// honoring ExplicitOnly protection against prefix wildcards.
func RuleMatchesOp(pattern, op string, explicitOnly bool) bool {
	return schema.MatchPattern(pattern, op, explicitOnly)
}

// condCheckOpts configures air-kit/go/authz/expr validation for AirCLI-CTL:
// context.node is an opaque identifier so prefix and ordering operators are forbidden.
var condCheckOpts = expr.CheckOptions{
	OpaqueRefs: []string{"context.node"},
}

// RuleDigest returns the hex sha256 digest of the canonical rules JSON.
func RuleDigest(rules []dpol.Rule) string {
	b, _ := json.Marshal(spi.CanonicalRules(toKitRules(rules)))
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// CanonicalRules returns rules in deterministic canonical form.
func CanonicalRules(rules []dpol.Rule) []dpol.Rule {
	return fromKitRules(spi.CanonicalRules(toKitRules(rules)))
}

// DiffRules computes added and removed rules between have and want.
func DiffRules(have, want []dpol.Rule) (added, removed []dpol.Rule) {
	a, r := spi.Diff(toKitRules(have), toKitRules(want))
	return fromKitRules(a), fromKitRules(r)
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
	"node.telemetry.series", "node.telemetry.traffic",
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
func MemberTemplate() []dpol.Rule {
	return fromKitRules(spi.CanonicalRules([]spi.Rule{
		spi.Allow(schema.AllFields(), memberTemplateOps...),
		spi.Allow(schema.SomeFields(memberHostUserFields...), "host_user.show"),
		spi.Allow(schema.SomeFields(api.TelemetryCoreFields...), "node.telemetry.latest", "node.telemetry.stream"),
	}))
}

func adminTemplateKit(metas map[string]schema.ActionMeta) []spi.Rule {
	var ops []string
	for op, m := range metas {
		if m.Delegable() {
			ops = append(ops, op)
		}
	}
	slices.Sort(ops)
	var rules []spi.Rule
	for len(ops) > 0 {
		n := min(port.MaxRuleOps, len(ops))
		rules = append(rules, spi.Allow(schema.AllFields(), ops[:n]...))
		ops = ops[n:]
	}
	return spi.CanonicalRules(rules)
}

// AdminTemplate is the locked template of the built-in role admin: every
// delegable operation of metas, listed explicitly.
func AdminTemplate(metas map[string]api.OpMeta) []dpol.Rule {
	kitMetas, ok := toKitMetas(metas)
	if !ok {
		return nil
	}
	return fromKitRules(adminTemplateKit(kitMetas))
}

// CheckRules validates rules against the operation metadata table and declared
// result-field table using air-kit's schema & expr validators.
func CheckRules(metas map[string]api.OpMeta, rules []dpol.Rule, fields map[string][]string) error {
	kitMetas, ok := toKitMetas(metas)
	if !ok {
		return fault.User(fault.Internal, "err.detail.access.authorization_metadata_unavailable", nil, "invalid authorization metadata")
	}
	return checkRulesKit(kitMetas, toKitRules(rules), fields)
}

func checkRulesKit(metas map[string]schema.ActionMeta, rules []spi.Rule, fields map[string][]string) error {
	if len(rules) > port.MaxRules {
		return fault.User(fault.Invalid, "err.detail.access.role_too_many_rules", map[string]string{"max": fmt.Sprint(port.MaxRules)}, "at most %d rules", port.MaxRules)
	}
	var reg *schema.Registry
	for i, r := range rules {
		n := fmt.Sprint(i + 1)
		if r.Effect != spi.EffectAllow && r.Effect != spi.EffectDeny {
			return fault.User(fault.Invalid, "err.detail.access.role_rule_effect", map[string]string{"rule": n}, "rule %d: effect must be allow or deny", i+1)
		}
		if len(r.Actions) == 0 || len(r.Actions) > port.MaxRuleOps {
			return fault.User(fault.Invalid, "err.detail.access.role_rule_ops", map[string]string{"rule": n, "max": fmt.Sprint(port.MaxRuleOps)}, "rule %d: 1..%d operations required", i+1, port.MaxRuleOps)
		}
		for _, op := range r.Actions {
			if err := checkOp(metas, op); err != nil {
				return fault.User(fault.Invalid, "err.detail.access.rule_d_w", map[string]string{"n": n}, "rule %d: %v", i+1, err)
			}
		}
		for _, c := range r.When {
			if err := expr.CheckWith(c, condCheckOpts); err != nil {
				return fault.User(fault.Invalid, "err.detail.access.rule_d_w", map[string]string{"n": n}, "rule %d: %v", i+1, err)
			}
		}
		if !r.Fields.IsAll() {
			fieldNames := r.Fields.Names()
			for _, f := range fieldNames {
				if f == "" || strings.ContainsAny(f, "*?[]") {
					return fault.User(fault.Invalid, "err.detail.access.rule_d_invalid_field_q", map[string]string{"n": n, "value": fmt.Sprint(f)}, "rule %d: invalid field %q", i+1, f)
				}
			}
			if len(fieldNames) > 0 && fields != nil {
				if reg == nil {
					var err error
					reg, err = buildRegistry(metas, fields)
					if err != nil {
						return fault.User(fault.Invalid, "err.detail.access.rule_d_w", map[string]string{"n": n}, "rule %d: %v", i+1, err)
					}
				}
				if err := checkFields(reg, r, fields); err != nil {
					return fault.User(fault.Invalid, "err.detail.access.rule_d_w", map[string]string{"n": n}, "rule %d: %v", i+1, err)
				}
			}
		}
	}
	return nil
}

func checkFields(reg *schema.Registry, r spi.Rule, fields map[string][]string) error {
	for _, op := range reg.Expand(r.Actions) {
		declared, ok := fields[op]
		if !ok || len(declared) == 0 {
			return fault.User(fault.Invalid, "err.detail.access.s_declares_no_crop_fields", map[string]string{"value": fmt.Sprint(op)}, "%s declares no crop fields", op)
		}
		for _, f := range r.Fields.Names() {
			if !slices.Contains(declared, f) {
				return fault.User(fault.Invalid, "err.detail.access.s_has_no_field_q", map[string]string{"op": fmt.Sprint(op), "field": fmt.Sprint(f)}, "%s has no field %q", op, f)
			}
		}
	}
	return nil
}

func checkOp(metas map[string]schema.ActionMeta, op string) error {
	if prefix, ok := strings.CutSuffix(op, "*"); ok {
		if !strings.HasSuffix(prefix, ".") {
			return fault.User(fault.Invalid, "err.detail.access.role_wildcard", map[string]string{"op": op}, "%s: a wildcard is a prefix ending in \".*\"", op)
		}
		for o, m := range metas {
			if m.Delegable() && schema.MatchPattern(op, o, m.ExplicitOnly) {
				return nil
			}
		}
		return fault.User(fault.Invalid, "err.detail.access.s_selects_no_delegable_operation_explicit_only_reads", map[string]string{"value": fmt.Sprint(op)}, "%s selects no delegable operation (explicit-only reads must be listed by name)", op)
	}
	m, ok := metas[op]
	switch {
	case !ok:
		return fault.User(fault.Invalid, "err.detail.access.role_unknown_operation", map[string]string{"op": op}, "unknown operation %s", op)
	case m.Mode == schema.ModeSelf:
		return fault.User(fault.Invalid, "err.detail.access.s_acts_only_on_the_calling_account_mode", map[string]string{"value": fmt.Sprint(op)}, "%s acts only on the calling account (mode self): it is never part of a grant", op)
	case !m.Delegable():
		return fault.User(fault.Invalid, "err.detail.access.s_has_mode_s_only_authorized_operations_can", map[string]string{"op": fmt.Sprint(op), "mode": fmt.Sprint(m.Mode)}, "%s has mode %s: only authorized operations can be part of a grant", op, m.Mode)
	}
	return nil
}

func normalizeLocalNode(rules []spi.Rule, localID string) []spi.Rule {
	if localID == "" || localID == "local" || len(rules) == 0 {
		return rules
	}
	out := make([]spi.Rule, len(rules))
	for i, r := range rules {
		nr := r
		if len(r.When) > 0 {
			nr.When = make([]expr.Cond, len(r.When))
			for j, c := range r.When {
				nr.When[j] = normLocalCond(c, localID)
			}
		}
		out[i] = nr
	}
	return out
}

func normLocalCond(c expr.Cond, localID string) expr.Cond {
	switch {
	case len(c.All) > 0:
		cs := make([]expr.Cond, len(c.All))
		for i, x := range c.All {
			cs[i] = normLocalCond(x, localID)
		}
		return expr.Cond{All: cs}
	case len(c.Any) > 0:
		cs := make([]expr.Cond, len(c.Any))
		for i, x := range c.Any {
			cs[i] = normLocalCond(x, localID)
		}
		return expr.Cond{Any: cs}
	case c.Not != nil:
		n := normLocalCond(*c.Not, localID)
		return expr.Cond{Not: &n}
	case c.Eq != nil:
		return expr.Cond{Eq: normLocalCmp(c.Eq, localID)}
	case c.Ne != nil:
		return expr.Cond{Ne: normLocalCmp(c.Ne, localID)}
	case c.In != nil && c.In.Left.Ref == "context.node":
		vals := make([]string, len(c.In.Right))
		for i, v := range c.In.Right {
			if v == "local" {
				vals[i] = localID
			} else {
				vals[i] = v
			}
		}
		return expr.Cond{In: &expr.InCmp{Left: c.In.Left, Right: vals}}
	default:
		return c
	}
}

func normLocalCmp(c *expr.Cmp, localID string) *expr.Cmp {
	if c == nil {
		return nil
	}
	cp := *c
	if cp.Left.Ref == "context.node" && cp.Right.Str != nil && *cp.Right.Str == "local" {
		s := localID
		cp.Right = expr.Expr{Str: &s}
	} else if cp.Right.Ref == "context.node" && cp.Left.Str != nil && *cp.Left.Str == "local" {
		s := localID
		cp.Left = expr.Expr{Str: &s}
	}
	return &cp
}

func buildRegistry(metas map[string]schema.ActionMeta, fields map[string][]string) (*schema.Registry, error) {
	reg := schema.NewRegistry()
	for op, m := range metas {
		am := m
		if am.Name == "" {
			am.Name = op
		}
		if fields != nil {
			if f := fields[op]; len(f) > 0 && len(am.DeclaredFields) == 0 {
				am.DeclaredFields = slices.Clone(f)
			}
		}
		if err := reg.RegisterAction(am); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

// RuleBook adapts this package's pure-boundary rule functions into a value
// implementing policy.RuleEngine without leaking authz or air-kit imports.
type RuleBook struct{}

func (RuleBook) CheckRules(metas map[string]api.OpMeta, rules []dpol.Rule, fields map[string][]string) error {
	return CheckRules(metas, rules, fields)
}
func (RuleBook) CanonicalRules(rules []dpol.Rule) []dpol.Rule {
	return CanonicalRules(rules)
}
func (RuleBook) RuleDigest(rules []dpol.Rule) string {
	return RuleDigest(rules)
}
func (RuleBook) DiffRules(have, want []dpol.Rule) (added, removed []dpol.Rule) {
	return DiffRules(have, want)
}
func (RuleBook) MemberTemplate() []dpol.Rule {
	return MemberTemplate()
}
func (RuleBook) AdminTemplate(metas map[string]api.OpMeta) []dpol.Rule {
	return AdminTemplate(metas)
}
