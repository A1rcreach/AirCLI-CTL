package api

// Compose file versions (control service): the text of an adopted or
// registered compose project's files, versioned in ctl.db.
const (
	OpServiceComposeHistory Op = "service.compose.history"
	OpServiceComposeShow    Op = "service.compose.show"
	OpServiceComposeImport  Op = "service.compose.import"
	OpServiceComposeSet     Op = "service.compose.set"
)

// Sources of a compose version: read off the machine, or set through
// AirCreach.
const (
	ComposeSourceImport = "import"
	ComposeSourceSet    = "set"
)

// ComposeShowParams reads version Version of the service's compose text
// (0: the newest).
type ComposeShowParams struct {
	Name    string `json:"name"`
	Version int    `json:"version,omitempty"`
}

// ComposeImportParams records the project's files as they are on the
// machine (a file whose text differs from its newest version).
type ComposeImportParams struct {
	Name string `json:"name"`
	Note string `json:"note,omitempty"`
}

// ComposeSetParams writes Text into Path (one of the project's files)
// and records it, when the newest version of Path is ExpectVersion (0:
// none recorded yet).
type ComposeSetParams struct {
	Name          string `json:"name"`
	Path          string `json:"path"`
	Text          string `json:"text"`
	ExpectVersion int    `json:"expect_version"`
	Note          string `json:"note,omitempty"`
}

// ComposeVersionInfo is one recorded version without its text.
type ComposeVersionInfo struct {
	Version   int    `json:"version"`
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	Size      int    `json:"size"`
	Source    string `json:"source"` // import|set
	Author    string `json:"author"`
	Note      string `json:"note"`
	CreatedAt int64  `json:"created_at"`
}

// ComposeHistoryResult lists the versions, newest first.
type ComposeHistoryResult struct {
	Versions []ComposeVersionInfo `json:"versions"`
}

// ComposeVersionResult is one version with its text.
type ComposeVersionResult struct {
	ComposeVersionInfo
	Text string `json:"text"`
}

// ComposeImportResult says what an import recorded: the new versions,
// the files already recorded as they are, the files named but gone.
type ComposeImportResult struct {
	Recorded  []ComposeVersionInfo `json:"recorded"`
	Unchanged []string             `json:"unchanged"`
	Missing   []string             `json:"missing"`
}
