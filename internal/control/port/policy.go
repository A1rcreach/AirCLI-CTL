package port

import (
	"fmt"

	"github.com/A1rcreach/air-kit/go/authz/expr"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

// Built-in roles: admin is locked (expanded from authz.AdminTemplate); member
// starts at authz.MemberTemplate and may be edited, reset and rolled back like
// a custom role.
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
