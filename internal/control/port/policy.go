package port

import "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"

// PolicyRepo stores the roles and their versions. Owned by
// control/app/policy; the authorizer reads it. A version is written once
// and never changed: there is no update or delete of a version (only its
// role's deletion takes it along).
type PolicyRepo interface {
	ListRoles() ([]policy.Role, error)
	// Role returns a role (ErrNotFound if none).
	Role(name string) (policy.Role, error)
	// CreateRole stores a custom role with its first version.
	CreateRole(r policy.Role, v policy.Version) error
	// DeleteRole deletes a custom role and its versions.
	DeleteRole(name string) error
	// AddVersion appends a version (the role's next) and makes it the
	// role's version in effect.
	AddVersion(v policy.Version) error
	// Version returns one version of a role (ErrNotFound if none).
	Version(role string, n int64) (policy.Version, error)
	// Versions lists a role's versions, oldest first.
	Versions(role string) ([]policy.Version, error)
	// Current returns the version in effect of each named role that has
	// one (admin has none).
	Current(roles []string) ([]policy.Version, error)
	// TemplateNotice is the notice of user's managed template (a fresh
	// database holds its own template's, adopted); PutTemplateNotice
	// replaces it.
	TemplateNotice() (policy.TemplateNotice, error)
	PutTemplateNotice(n policy.TemplateNotice) error
	// AuthzRevision is the authorization revision: it only grows, and
	// ctl.db triggers bump it in the transaction of every change to what
	// an account may do (a role created or deleted, a version published,
	// a role assigned or taken away, an account disabled, enabled,
	// deleted, bound or unbound).
	AuthzRevision() (int64, error)
}
