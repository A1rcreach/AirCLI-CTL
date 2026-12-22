package api

// OpMeta is the wire representation of an operation's orthogonal
// authorization metadata shared between the host agent and the control plane.
type OpMeta struct {
	Mode          string `json:"mode"`
	OwnerRelation bool   `json:"owner_relation,omitempty"`
	ExplicitOnly  bool   `json:"explicit_only,omitempty"`
}
