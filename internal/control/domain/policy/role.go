package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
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

// Rule permits operations: public reads, and service operations on the
// services the selector covers (an empty selector covers every service).
type Rule struct {
	Ops      []string        `json:"ops"` // exact op names, or a "service.*" style prefix wildcard of service operations
	Selector ServiceSelector `json:"selector"`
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

// Label is the rule a decision by the version names: role:<name>@<version>.
func (v Version) Label() string { return fmt.Sprintf("role/%s@%d", v.Role, v.Version) }

// Empty reports whether the selector narrows nothing.
func (s ServiceSelector) Empty() bool {
	return len(s.Names) == 0 && len(s.Homes) == 0 && len(s.Runtimes) == 0 && !s.PlainOnly
}

// Canonical is the canonical form of rules: every list sorted without
// duplicates, the rules sorted by their JSON and without duplicates.
// Equal canonical forms mean equal permissions of the same form.
func Canonical(rules []Rule) []Rule {
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		out = append(out, Rule{Ops: set(r.Ops), Selector: ServiceSelector{Names: set(r.Selector.Names), Homes: set(r.Selector.Homes), Runtimes: set(r.Selector.Runtimes), PlainOnly: r.Selector.PlainOnly}})
	}
	slices.SortFunc(out, func(a, b Rule) int { return strings.Compare(key(a), key(b)) })
	return slices.CompactFunc(out, func(a, b Rule) bool { return key(a) == key(b) })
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
func MemberTemplate() []Rule { return Canonical([]Rule{{Ops: memberTemplateOps}}) }

// Limits of a role version.
const (
	MaxRules   = 32
	MaxRuleOps = 64
)

// CheckRules checks that rules may be a role's: every op exists and is a
// public read or a service operation; a wildcard selects service
// operations only (public reads are listed by name) and must select one;
// a selector narrows service operations only, so a rule that carries one
// names no public read; a selector matches service names, service roots
// and runtimes exactly, so it holds no pattern. Self operations act on the calling
// account and are never part of a role; admin-only, internal and entry
// operations never are either (whatever a stored rule says, Evaluate
// decides them by class first).
func CheckRules(classes map[string]Class, rules []Rule) error {
	if len(rules) > MaxRules {
		return fmt.Errorf("at most %d rules", MaxRules)
	}
	for i, r := range rules {
		if len(r.Ops) == 0 || len(r.Ops) > MaxRuleOps {
			return fmt.Errorf("rule %d: 1..%d operations required", i+1, MaxRuleOps)
		}
		for _, op := range r.Ops {
			if err := checkOp(classes, op, !r.Selector.Empty()); err != nil {
				return fmt.Errorf("rule %d: %w", i+1, err)
			}
		}
		for _, n := range slices.Concat(r.Selector.Names, r.Selector.Homes, r.Selector.Runtimes) {
			if n == "" || strings.ContainsAny(n, "*?[]") {
				return fmt.Errorf("rule %d: selector entry %q: a selector matches names, service roots and runtimes exactly (no patterns, no empty entries)", i+1, n)
			}
		}
		for _, rt := range r.Selector.Runtimes {
			if !runtimes.Known(rt) {
				return fmt.Errorf("rule %d: selector runtime %q (%s)", i+1, rt, strings.Join(runtimes.Kinds(), "|"))
			}
		}
	}
	return nil
}

func checkOp(classes map[string]Class, op string, selector bool) error {
	if prefix, ok := strings.CutSuffix(op, "*"); ok {
		if !strings.HasSuffix(prefix, ".") {
			return fmt.Errorf("%s: a wildcard is a prefix ending in \".*\"", op)
		}
		for o, c := range classes {
			if wildcard(op, o) && c == ServiceOp {
				return nil
			}
		}
		return fmt.Errorf("%s selects no service operation (a wildcard never covers public reads: list them by name)", op)
	}
	c, ok := classes[op]
	switch {
	case !ok:
		return fmt.Errorf("unknown operation %s", op)
	case c == Self:
		return fmt.Errorf("%s acts only on the calling account (class self): it is never part of a role", op)
	case !c.Delegable():
		return fmt.Errorf("%s is class %s: only public reads and service operations can be part of a role", op, c)
	case selector && c == RoleRead:
		return fmt.Errorf("%s is a public read: a selector narrows service operations only, put it in a rule without one", op)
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
