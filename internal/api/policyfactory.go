package api

// The notice that the built-in role user has a new factory template
// (control/app/policy): shown and dismissed here, adopted by
// policy.role.reset.
const (
	OpPolicyFactoryShow    Op = "policy.factory.show"
	OpPolicyFactoryDismiss Op = "policy.factory.dismiss"
)

// PolicyFactoryResult is the notice: Digest is the factory template's,
// Version the version of user in effect when it was noticed, Added and
// Dropped the ops a reset to it adds and drops, State pending, dismissed or
// adopted (who decided and when; airctl for a fresh database's own
// template). CurrentVersion is user's version in effect now.
type PolicyFactoryResult struct {
	Digest         string   `json:"digest"`
	Version        int64    `json:"version"`
	CurrentVersion int64    `json:"current_version"`
	Added          []string `json:"added"`
	Dropped        []string `json:"dropped"`
	State          string   `json:"state"`
	DecidedBy      string   `json:"decided_by,omitempty"`
	DecidedAt      int64    `json:"decided_at,omitempty"`
}

// PolicyFactoryDismissParams ignores the factory template of Digest.
type PolicyFactoryDismissParams struct {
	Digest string `json:"digest"`
}

// PolicyFactoryChanged is the data of EventPolicyFactoryChanged.
type PolicyFactoryChanged struct {
	Digest string `json:"digest"`
	State  string `json:"state"`
	By     string `json:"by,omitempty"`
}
