package policy

// Sources of a grant.
const (
	GrantRole      = "role"
	GrantDirect    = "direct"
	GrantTemporary = "temporary"
)

// Grant is one authorization given to an account: a role (the holder
// sees the role's current version), a direct set of rules, or a
// temporary set of rules. Empty time bounds mean the grant is always
// in force. The evaluator sees only grants the snapshot has already
// kept as active.
type Grant struct {
	ID        string
	Account   string
	Source    string
	Role      string
	Rules     []Rule
	NotBefore int64
	NotAfter  int64
	CreatedBy string
	CreatedAt int64
	// Version is the role version label when Source is role
	// (role/<name>@<version>).
	Version string
}

// Active reports whether the grant is in force at now. A zero bound is
// open.
func (g Grant) Active(now int64) bool {
	if g.NotBefore > 0 && now < g.NotBefore {
		return false
	}
	if g.NotAfter > 0 && now >= g.NotAfter {
		return false
	}
	return true
}

// Label is the grant a decision names: the role version, or grant/<id>.
func (g Grant) Label() string {
	if g.Source == GrantRole && g.Version != "" {
		return g.Version
	}
	return "grant/" + g.ID
}

// RoleGrants turns role versions into grants, for tests and for a
// snapshot that has already loaded the versions in effect.
func RoleGrants(vs []Version) []Grant {
	out := make([]Grant, 0, len(vs))
	for _, v := range vs {
		out = append(out, Grant{Source: GrantRole, Role: v.Role, Rules: v.Rules, Version: v.Label()})
	}
	return out
}
