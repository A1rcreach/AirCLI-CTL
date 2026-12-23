package api

// Authorization modes carried by OpMeta.Mode (the single orthogonal vocabulary
// shared across the daemon table, control plane, contract, and console).
const (
	ModeAnonymous  = "anonymous"
	ModeSelf       = "self"
	ModeAuthorized = "authorized"
	ModeInternal   = "internal"
)

// OpMeta is the wire representation of an operation's orthogonal
// authorization metadata shared between the host agent and the control plane.
type OpMeta struct {
	Mode          string `json:"mode"`
	OwnerRelation bool   `json:"owner_relation,omitempty"`
	ExplicitOnly  bool   `json:"explicit_only,omitempty"`
}

// ValidMode reports whether mode is one of the four defined authorization modes.
func ValidMode(mode string) bool {
	switch mode {
	case ModeAnonymous, ModeSelf, ModeAuthorized, ModeInternal:
		return true
	}
	return false
}

// Delegable reports whether operations with m may be granted in roles/grants.
func (m OpMeta) Delegable() bool { return m.Mode == ModeAuthorized }

// AllowsRelation reports whether m permits the named relation shortcut.
func (m OpMeta) AllowsRelation(rel string) bool {
	return rel == "owner" && m.OwnerRelation
}
