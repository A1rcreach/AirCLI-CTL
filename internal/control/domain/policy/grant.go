package policy

// Sources of a grant.
const (
	GrantRole      = "role"
	GrantDirect    = "direct"
	GrantTemporary = "temporary"
)

// Window is the validity interval of a grant in unix seconds.
// Zero bounds mean open (no lower / no upper bound).
type Window struct {
	NotBefore int64
	NotAfter  int64
}

// Active reports whether the window is in force at now.
func (w Window) Active(now int64) bool {
	if w.NotBefore > 0 && now < w.NotBefore {
		return false
	}
	if w.NotAfter > 0 && now >= w.NotAfter {
		return false
	}
	return true
}

// Covers reports whether w is at least as long as target: it must begin no
// later than target and end no earlier than target.
func (w Window) Covers(target Window) bool {
	// Lower bound: w.NotBefore <= target.NotBefore (0 means -infinity).
	if w.NotBefore > 0 {
		if target.NotBefore == 0 || target.NotBefore < w.NotBefore {
			return false
		}
	}
	// Upper bound: w.NotAfter >= target.NotAfter (0 means +infinity).
	if w.NotAfter > 0 {
		if target.NotAfter == 0 || target.NotAfter > w.NotAfter {
			return false
		}
	}
	return true
}

// Grant is one authorization given to an account: a role (the holder
// sees the role's current version), a direct set of rules, or a
// temporary set of rules.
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

// Window returns the grant's validity interval.
func (g Grant) Window() Window {
	return Window{NotBefore: g.NotBefore, NotAfter: g.NotAfter}
}

// Active reports whether the grant is in force at now. A zero bound is open.
func (g Grant) Active(now int64) bool {
	return g.Window().Active(now)
}

// Label is the grant a decision names: the role version, or grant/<id>.
func (g Grant) Label() string {
	if g.Source == GrantRole && g.Version != "" {
		return g.Version
	}
	return "grant/" + g.ID
}

// RoleGrants turns role versions into grants, for tests and snapshots.
func RoleGrants(vs []Version) []Grant {
	out := make([]Grant, 0, len(vs))
	for _, v := range vs {
		out = append(out, Grant{Source: GrantRole, Role: v.Role, Rules: v.Rules, Version: v.Label()})
	}
	return out
}
