package api

// Immutable configuration versioning and dry-run diff preview operations
// across the service (compose, systemd_unit) and gateway domains.
// Plaintext environment values and secrets are never stored in version
// snapshots or diff hunks.
const (
	OpServiceComposeHistory Op = "service.compose.history"
	OpServiceComposeShow    Op = "service.compose.show"
	OpServiceComposeImport  Op = "service.compose.import"
	OpServiceComposePreview Op = "service.compose.preview"
	OpServiceComposeSet     Op = "service.compose.set"

	OpServiceUnitHistory Op = "service.unit.history"
	OpServiceUnitShow    Op = "service.unit.show"
	OpServiceUnitPreview Op = "service.unit.preview"
	OpServiceUnitApply   Op = "service.unit.apply"
)

// Configuration versioning domains (strict allowlist; unknown domains are denied).
const (
	ConfigDomainCompose     = "compose"
	ConfigDomainSystemdUnit = "systemd_unit"
	ConfigDomainGateway     = "gateway"
)

// Configuration version sources.
const (
	ConfigSourceImport   = "import"
	ConfigSourceSet      = "set"
	ConfigSourceInstall  = "install"
	ConfigSourceApply    = "apply"
	ConfigSourceRollback = "rollback"
)

// Backend-authoritative risk levels for a configuration diff plan.
const (
	ConfigRiskLow      = "low"
	ConfigRiskMedium   = "medium"
	ConfigRiskHigh     = "high"
	ConfigRiskCritical = "critical"
)

// ConfigVersionInfo is one immutable recorded configuration snapshot without its text.
type ConfigVersionInfo struct {
	Domain    string `json:"domain"`
	Target    string `json:"target"`
	Revision  int    `json:"revision"`
	Path      string `json:"path,omitempty"`
	SHA256    string `json:"sha256"`
	Size      int    `json:"size"`
	Source    string `json:"source"` // import|set|install|apply|rollback
	Author    string `json:"author"`
	Note      string `json:"note"`
	CreatedAt int64  `json:"created_at"`
}

// ConfigVersionResult is one immutable recorded configuration snapshot with its sanitized text.
type ConfigVersionResult struct {
	ConfigVersionInfo
	Text string `json:"text"`
}

// ConfigHistoryResult is a bounded page of immutable configuration versions, newest first.
type ConfigHistoryResult struct {
	Domain     string              `json:"domain"`
	Target     string              `json:"target"`
	Versions   []ConfigVersionInfo `json:"versions"`
	Total      int                 `json:"total"`
	HasMore    bool                `json:"has_more"`
	NextBefore int                 `json:"next_before,omitempty"`
}

// ConfigDiffLine is one line in a structured diff hunk.
type ConfigDiffLine struct {
	Kind string `json:"kind"` // context|add|del
	Text string `json:"text"`
}

// ConfigDiffHunk is one contiguous diff block with surrounding context.
type ConfigDiffHunk struct {
	OldStart int              `json:"old_start"`
	OldCount int              `json:"old_count"`
	NewStart int              `json:"new_start"`
	NewCount int              `json:"new_count"`
	Lines    []ConfigDiffLine `json:"lines"`
}

// ConfigValidationIssue is a structured validation or safety finding on a diff plan.
type ConfigValidationIssue struct {
	Severity string `json:"severity"` // info|warn|error
	Code     string `json:"code"`
	Message  string `json:"message"`
}

// ConfigDiffPlan is the stateless dry-run preview of a configuration change.
// Callers pass ExpectedRevision and ExpectedSHA256 back to the apply/set/rollback
// operation for optimistic concurrency control (TOCTOU protection).
type ConfigDiffPlan struct {
	Domain           string                  `json:"domain"`
	Target           string                  `json:"target"`
	Path             string                  `json:"path,omitempty"`
	ExpectedRevision int                     `json:"expected_revision"`
	ExpectedSHA256   string                  `json:"expected_sha256"`
	ProposedSHA256   string                  `json:"proposed_sha256"`
	Changed          bool                    `json:"changed"`
	Added            int                     `json:"added"`
	Removed          int                     `json:"removed"`
	Truncated        bool                    `json:"truncated,omitempty"`
	RedactedLines    int                     `json:"redacted_lines,omitempty"`
	UnifiedDiff      string                  `json:"unified_diff"`
	Hunks            []ConfigDiffHunk        `json:"hunks"`
	RiskLevel        string                  `json:"risk_level"` // low|medium|high|critical
	Issues           []ConfigValidationIssue `json:"issues"`
	Stateless        bool                    `json:"stateless"`
}

// ServiceConfigHistoryParams lists bounded immutable versions for a service's
// compose or systemd_unit configuration.
type ServiceConfigHistoryParams struct {
	Name           string `json:"name"`
	Path           string `json:"path,omitempty"`
	BeforeRevision int    `json:"before_revision,omitempty"`
	Limit          int    `json:"limit,omitempty"`
}

// ServiceConfigShowParams reads one immutable version of a service's compose
// or systemd_unit configuration (revision 0: the newest).
type ServiceConfigShowParams struct {
	Name     string `json:"name"`
	Revision int    `json:"revision,omitempty"`
}

// ComposeImportParams records the project's files as they are on the machine
// (sanitized; a file whose sanitized text differs from its newest version).
type ComposeImportParams struct {
	Name string `json:"name"`
	Note string `json:"note,omitempty"`
}

// ComposeImportResult says what an import recorded.
type ComposeImportResult struct {
	Recorded  []ConfigVersionInfo `json:"recorded"`
	Unchanged []string            `json:"unchanged"`
	Missing   []string            `json:"missing"`
}

// ComposePreviewParams dry-runs a proposed compose file edit and returns a ConfigDiffPlan.
type ComposePreviewParams struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Text string `json:"text"`
}

// ComposeSetParams writes Text into Path (one of the project's files) and
// records a sanitized immutable version when the newest version of Path matches
// ExpectRevision (and ExpectSHA256 when provided).
type ComposeSetParams struct {
	Name           string `json:"name"`
	Path           string `json:"path"`
	Text           string `json:"text"`
	ExpectRevision int    `json:"expect_revision"`
	ExpectSHA256   string `json:"expect_sha256,omitempty"`
	Note           string `json:"note,omitempty"`
}

// UnitPreviewParams dry-runs a systemd unit drop-in diff plan:
// - default (Spec == nil && RollbackRevision == 0): rendered current spec vs latest recorded unit version
// - Spec != nil: rendered proposed Spec vs latest recorded unit version
// - RollbackRevision > 0: historical revision vs latest recorded unit version
type UnitPreviewParams struct {
	Name             string       `json:"name"`
	Spec             *ServiceSpec `json:"spec,omitempty"`
	RollbackRevision int          `json:"rollback_revision,omitempty"`
}

// UnitApplyParams applies the service's current rendered systemd unit drop-in
// with optimistic locking against the latest recorded systemd_unit revision.
type UnitApplyParams struct {
	Name           string `json:"name"`
	ExpectRevision int    `json:"expect_revision"`
	ExpectSHA256   string `json:"expect_sha256,omitempty"`
	Note           string `json:"note,omitempty"`
}
