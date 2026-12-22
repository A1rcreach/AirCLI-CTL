package port

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

// Built-in roles: admin is locked (expanded from AdminTemplate); member starts
// at MemberTemplate and may be edited, reset and rolled back like a custom role.
const (
	RoleAdmin  = "admin"
	RoleMember = "member"
)

// BuiltinRole reports whether name is a built-in role.
func BuiltinRole(name string) bool { return name == RoleAdmin || name == RoleMember }

// Role is one named role in ctl.db.
type Role struct {
	Name      string
	Builtin   bool
	Note      string
	Current   int64 // 0 for admin (locked, no stored version)
	CreatedBy string
	CreatedAt int64
}

// Sources of a role version.
const (
	SourceManaged  = "managed"
	SourceEdit     = "edit"
	SourceReset    = "reset"
	SourceRollback = "rollback"
)

// RoleVersion is one immutable published version of a role stored in ctl.db.
type RoleVersion struct {
	Role           string
	Version        int64
	Rules          []spi.Rule
	Digest         string
	Source         string
	TemplateDigest string
	CreatedBy      string
	CreatedAt      int64
}

// Label is the audit identifier for this role version ("role/<name>@<version>").
func (v RoleVersion) Label() string { return fmt.Sprintf("role/%s@%d", v.Role, v.Version) }

// Grant sources stored in ctl.db.
const (
	GrantRole      = "role"
	GrantDirect    = "direct"
	GrantTemporary = "temporary"
)

// AccessGrant is one stored access grant (role, direct, or temporary) in ctl.db.
type AccessGrant struct {
	ID        string
	Account   string
	Source    string
	Role      string
	Rules     []spi.Rule
	NotBefore int64
	NotAfter  int64
	CreatedBy string
	CreatedAt int64
}

// Window returns the grant's validity interval.
func (g AccessGrant) Window() expr.Window {
	return expr.Window{NotBefore: g.NotBefore, NotAfter: g.NotAfter}
}

// Active reports whether g is active at unix timestamp now.
func (g AccessGrant) Active(now int64) bool { return g.Window().Active(now) }

// Label returns the audit identifier for non-role grants (or "role/<name>" when
// version is not yet resolved).
func (g AccessGrant) Label() string {
	switch g.Source {
	case GrantRole:
		return "role/" + g.Role
	case GrantTemporary:
		return "temp/" + g.ID
	default:
		return "direct/" + g.ID
	}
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

// Limits of a role version.
const (
	MaxRules   = 256
	MaxRuleOps = 128
)

// CanonicalRules returns the sorted, deduplicated canonical form of rules.
func CanonicalRules(rules []spi.Rule) []spi.Rule {
	items := make([]expr.RuleItem, len(rules))
	for i, r := range rules {
		items[i] = expr.RuleItem{
			Effect:  string(r.Effect),
			Actions: r.Actions,
			When:    r.When,
			Fields:  r.Fields,
		}
	}
	canon := expr.CanonicalRules(items)
	out := make([]spi.Rule, len(canon))
	for i, c := range canon {
		out[i] = spi.Rule{
			Effect:  spi.Effect(c.Effect),
			Actions: c.Actions,
			When:    c.When,
			Fields:  c.Fields,
		}
	}
	return out
}

// RuleDigest returns the hex sha256 digest of the canonical rules JSON.
func RuleDigest(rules []spi.Rule) string {
	b, _ := json.Marshal(CanonicalRules(rules))
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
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
func MemberTemplate() []spi.Rule {
	return CanonicalRules([]spi.Rule{
		{Effect: spi.EffectAllow, Actions: slices.Clone(memberTemplateOps)},
		{Effect: spi.EffectAllow, Actions: []string{"host_user.show"}, Fields: slices.Clone(memberHostUserFields)},
	})
}

// DiffRules computes the canonical rules added and removed when moving from have to want.
func DiffRules(have, want []spi.Rule) (added, removed []spi.Rule) {
	toItems := func(rs []spi.Rule) []expr.RuleItem {
		out := make([]expr.RuleItem, len(rs))
		for i, r := range rs {
			out[i] = expr.RuleItem{Effect: string(r.Effect), Actions: r.Actions, When: r.When, Fields: r.Fields}
		}
		return out
	}
	fromItems := func(items []expr.RuleItem) []spi.Rule {
		if len(items) == 0 {
			return nil
		}
		out := make([]spi.Rule, len(items))
		for i, c := range items {
			out[i] = spi.Rule{Effect: spi.Effect(c.Effect), Actions: c.Actions, When: c.When, Fields: c.Fields}
		}
		return out
	}
	a, r := expr.Diff(toItems(have), toItems(want))
	return fromItems(a), fromItems(r)
}

// PolicyRepo is the access-policy repository (roles, immutable versions,
// access grants, member's template notice and the authorization revision).
type PolicyRepo interface {
	ListRoles() ([]Role, error)
	Role(name string) (Role, error)
	CreateRole(r Role, v RoleVersion) error
	DeleteRole(name string) error
	AddVersion(v RoleVersion) error
	Version(role string, n int64) (RoleVersion, error)
	Versions(role string) ([]RoleVersion, error)
	Current(roles []string) ([]RoleVersion, error)
	TemplateNotice() (TemplateNotice, error)
	PutTemplateNotice(n TemplateNotice) error
	AuthzRevision() (int64, error)
	GrantsOf(account string) ([]AccessGrant, error)
	ListGrants(account string) ([]AccessGrant, error)
	AccessGrant(id string) (AccessGrant, error)
	PutAccessGrant(g AccessGrant) error
	DeleteAccessGrant(id string) error
	DeleteExpiredGrants(now int64) (int64, error)
	RoleHolders(role string) ([]string, error)
	Assignments() (map[string][]string, error)
}
