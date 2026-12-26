package api

import "encoding/json"

// The facts of the caller's own permissions (the web console's access
// module and the CLI consume them; nothing is decided on the client).
const (
	OpAccessCapabilities Op = "access.capabilities"
	OpAccessCheck        Op = "access.check"
)

// AccessCheckMax is the most items one access.check answers.
const AccessCheckMax = 200

// Effects a verdict reports: read changes nothing; write changes the
// system or its records (it has a confirmation tier, the web's read-only
// mode refuses it); self_service changes only the caller's own interface
// settings or reading state (no confirmation, the read-only mode lets it
// through).
type Effect string

const (
	EffectRead        Effect = "read"
	EffectWrite       Effect = "write"
	EffectSelfService Effect = "self_service"
)

// Valid reports whether e is a defined operation effect.
func (e Effect) Valid() bool {
	return e == EffectRead || e == EffectWrite || e == EffectSelfService
}

// ConfirmTier is the wire form of a confirmation tier (Confirm.String):
// none, standard or critical.
type ConfirmTier string

const (
	ConfirmTierNone     ConfirmTier = "none"
	ConfirmTierStandard ConfirmTier = "standard"
	ConfirmTierCritical ConfirmTier = "critical"
)

// Verdict is how policy decides one operation for the caller: allowed or
// not (with the reason code of a denial, one of the policy's reason
// codes), the effect and the web confirmation tier (none, standard, critical).
type Verdict struct {
	Allow      bool        `json:"allow"`
	ReasonCode string      `json:"reason_code,omitempty"`
	Effect     Effect      `json:"effect"`
	Confirm    ConfirmTier `json:"confirm"`
}

// CapabilityCaller is the account a capabilities snapshot is about (the caller).
type CapabilityCaller struct {
	Account string   `json:"account"`
	Roles   []string `json:"roles"`
}

// CapabilitiesParams asks for the caller's verdicts on no particular
// resource. NodeID, when set, is the node those verdicts are for.
type CapabilitiesParams struct {
	NodeID string `json:"node_id,omitempty"`
}

// CapabilitiesResult is the verdict of every operation for the caller on
// no particular resource, at one authorization revision.
type CapabilitiesResult struct {
	AuthzRevision  int64              `json:"authz_revision"`
	AuthzExpiresAt int64              `json:"authz_expires_at,omitempty"`
	Caller         CapabilityCaller   `json:"caller"`
	WebReadOnly    bool               `json:"web_read_only"`
	Ops            map[string]Verdict `json:"ops"`
}

// AccessCheckItem is one operation on one resource (its name; empty for
// none). NodeID is the node the asked operation would run on. Params,
// when set, are the full params of that operation (service.create and
// service.update send the complete contract).
type AccessCheckItem struct {
	Op       string          `json:"op"`
	Resource string          `json:"resource"`
	NodeID   string          `json:"node_id,omitempty"`
	Params   json.RawMessage `json:"params,omitempty"`
}

// AccessCheckParams asks for the caller's verdicts on up to
// AccessCheckMax items.
type AccessCheckParams struct {
	Items []AccessCheckItem `json:"items"`
}

// AccessCheckResult answers the items in order, all at one authorization
// revision.
type AccessCheckResult struct {
	AuthzRevision int64     `json:"authz_revision"`
	Results       []Verdict `json:"results"`
}
