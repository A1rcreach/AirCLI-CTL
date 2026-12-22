package access

// AuthMode is the orthogonal authorization mode of a host-agent operation.
type AuthMode uint8

const (
	ModeAuthorized AuthMode = iota + 1 // delegated to control plane; host agent checks link grant
	ModeInternal                       // local root or control service itself, never for an account
)

func (m AuthMode) String() string {
	switch m {
	case ModeAuthorized:
		return "authorized"
	case ModeInternal:
		return "internal"
	default:
		return "invalid"
	}
}

// OpMeta is the orthogonal authorization metadata of a host-agent operation.
type OpMeta struct {
	Mode          AuthMode
	OwnerRelation bool
	ExplicitOnly  bool
}

// Valid reports whether m names a known AuthMode.
func (m OpMeta) Valid() bool { return m.Mode == ModeAuthorized || m.Mode == ModeInternal }

// Delegable reports whether control-plane grants may name this operation.
func (m OpMeta) Delegable() bool { return m.Mode == ModeAuthorized }
