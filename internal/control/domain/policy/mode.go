package policy

// AuthMode is the orthogonal authorization mode of an operation.
type AuthMode uint8

const (
	// ModeAnonymous allows anyone before an account is known (sign-in, OIDC public endpoints).
	ModeAnonymous AuthMode = iota + 1
	// ModeSelf acts only on the calling account itself: any signed-in account, never part of a grant.
	ModeSelf
	// ModeAuthorized is decided solely by active grants (plus OwnerRelation when set on OpMeta).
	ModeAuthorized
	// ModeInternal is reserved for control-plane background principals; never for an account.
	ModeInternal
)

var authModeNames = [...]string{"", "anonymous", "self", "authorized", "internal"}

func (m AuthMode) String() string {
	if m < ModeAnonymous || m > ModeInternal {
		return "invalid"
	}
	return authModeNames[m]
}

// ParseAuthMode parses a canonical auth mode name.
func ParseAuthMode(s string) (AuthMode, bool) {
	for m := ModeAnonymous; m <= ModeInternal; m++ {
		if m.String() == s {
			return m, true
		}
	}
	return 0, false
}

// OpMeta is the orthogonal authorization metadata of an operation.
type OpMeta struct {
	Mode AuthMode
	// OwnerRelation allows the resource owner (Owner / HostOwner) without a grant,
	// unless an explicit deny matches.
	OwnerRelation bool
	// ExplicitOnly forbids matching by "prefix.*" wildcards: a rule must list the
	// operation by exact name.
	ExplicitOnly bool
}

// Delegable reports whether a role or grant rule may name an operation with this metadata.
func (m OpMeta) Delegable() bool { return m.Mode == ModeAuthorized }

// Valid reports whether m names a known AuthMode.
func (m OpMeta) Valid() bool { return m.Mode >= ModeAnonymous && m.Mode <= ModeInternal }
