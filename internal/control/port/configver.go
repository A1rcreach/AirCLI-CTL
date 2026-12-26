package port

// ConfigVersion is one immutable recorded configuration snapshot across the
// allowed domains (compose, systemd_unit, gateway). Stored Text is always
// sanitized (never carries plaintext environment values or secrets).
type ConfigVersion struct {
	Domain    string
	Target    string
	Revision  int
	Path      string
	Text      string
	SHA256    string
	Size      int    // bytes of Text (list queries leave Text empty)
	Source    string // import|set|install|apply|rollback
	Author    string
	Note      string
	CreatedAt int64
}

// ConfigVersionFilter bounds a history query.
type ConfigVersionFilter struct {
	Path           string
	BeforeRevision int // cursor: strictly < BeforeRevision (0 = from latest)
	Limit          int // clamped via cfgver.ClampLimit
}

// ConfigVersionPage is one bounded page of immutable configuration versions,
// ordered newest revision first.
type ConfigVersionPage struct {
	Versions   []ConfigVersion
	Total      int
	HasMore    bool
	NextBefore int
}

// ConfigVersionRepo persists immutable configuration versions for compose,
// systemd_unit, and gateway domains.
type ConfigVersionRepo interface {
	// ListConfigVersions returns a bounded page of versions without Text.
	ListConfigVersions(domain, target string, f ConfigVersionFilter) (ConfigVersionPage, error)
	// GetConfigVersion reads one version with Text (revision 0: the newest);
	// returns fault.NotFound when none exists.
	GetConfigVersion(domain, target string, revision int) (ConfigVersion, error)
	// LatestConfigVersion returns the newest version for (domain, target, path).
	// When path is "", returns the newest version across all paths for target.
	LatestConfigVersion(domain, target, path string) (ConfigVersion, bool, error)
	// AddConfigVersion appends v as the next monotonic revision for (domain, target)
	// and returns its assigned revision number.
	AddConfigVersion(v ConfigVersion) (int, error)
}
