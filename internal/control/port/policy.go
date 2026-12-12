package port

import "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"

// PolicyRepo stores the custom roles and their permissions. Owned by
// control/app/policy; the authorizer reads it.
type PolicyRepo interface {
	ListRoles() ([]policy.Role, error)
	// Role returns a custom role (ErrNotFound if none).
	Role(name string) (policy.Role, error)
	PutRole(r policy.Role) error
	// DeleteRole deletes a custom role and its permissions.
	DeleteRole(name string) error
	ListPermissions() ([]policy.Permission, error)
	AddPermission(p policy.Permission) (int64, error)
	DeletePermission(id int64) error
}
