package api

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
const (
	EffectRead        = "read"
	EffectWrite       = "write"
	EffectSelfService = "self_service"
)

// Verdict is how policy decides one operation for the caller: allowed or
// not (with the reason code of a denial, one of the policy's reason
// codes), the effect and the web confirmation tier (none, standard, critical).
type Verdict struct {
	Allow      bool   `json:"allow"`
	ReasonCode string `json:"reason_code,omitempty"`
	Effect     string `json:"effect"`
	Confirm    string `json:"confirm"`
}

// CapabilityCaller is the account a capabilities snapshot is about (the caller).
type CapabilityCaller struct {
	Account string   `json:"account"`
	Roles   []string `json:"roles"`
}

// CapabilitiesResult is the verdict of every operation for the caller on
// no particular resource, at one authorization revision.
type CapabilitiesResult struct {
	AuthzRevision int64              `json:"authz_revision"`
	Caller        CapabilityCaller   `json:"caller"`
	WebReadOnly   bool               `json:"web_read_only"`
	Ops           map[string]Verdict `json:"ops"`
}

// AccessCheckItem is one operation on one resource (its name; empty for
// none).
type AccessCheckItem struct {
	Op       string `json:"op"`
	Resource string `json:"resource"`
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
