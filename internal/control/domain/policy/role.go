package policy

// Role is a custom role: a named set of permissions.
type Role struct {
	Name      string
	Note      string
	CreatedBy string
	CreatedAt int64
}
