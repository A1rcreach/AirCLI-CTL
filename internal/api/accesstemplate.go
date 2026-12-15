package api

// The notice that the built-in role member has a new managed template
// (control/app/policy): shown and dismissed here, adopted by
// access.role.reset.
const (
	OpAccessTemplateShow    Op = "access.template.show"
	OpAccessTemplateDismiss Op = "access.template.dismiss"
)

// AccessTemplateResult is the notice: Digest is the managed template's,
// Version the version of user in effect when it was noticed, Added and
// Dropped the ops a reset to it adds and drops, State pending, dismissed or
// adopted (who decided and when; airctl for a fresh database's own
// template). CurrentVersion is user's version in effect now.
type AccessTemplateResult struct {
	Digest         string   `json:"digest"`
	Version        int64    `json:"version"`
	CurrentVersion int64    `json:"current_version"`
	Added          []string `json:"added"`
	Dropped        []string `json:"dropped"`
	State          string   `json:"state"`
	DecidedBy      string   `json:"decided_by,omitempty"`
	DecidedAt      int64    `json:"decided_at,omitempty"`
}

// AccessTemplateDismissParams ignores the managed template of Digest.
type AccessTemplateDismissParams struct {
	Digest string `json:"digest"`
}

// AccessTemplateChanged is the data of EventAccessTemplateChanged.
type AccessTemplateChanged struct {
	Digest string `json:"digest"`
	State  string `json:"state"`
	By     string `json:"by,omitempty"`
}
