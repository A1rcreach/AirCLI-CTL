package port

// ComposeVersion is one recorded version of a compose project service's
// file.
type ComposeVersion struct {
	Service   string
	Version   int
	Path      string
	Text      string
	SHA256    string
	Size      int    // bytes of Text (a list leaves Text out)
	Source    string // import|set
	Author    string
	Note      string
	CreatedAt int64
}

// ComposeRepo keeps the versions (control/app/service owns the table;
// deleting the service deletes them).
type ComposeRepo interface {
	// ComposeVersions lists a service's versions, newest first, without
	// their text.
	ComposeVersions(service string) ([]ComposeVersion, error)
	// ComposeVersion reads one (version 0: the newest); fault.NotFound
	// when there is none.
	ComposeVersion(service string, version int) (ComposeVersion, error)
	// AddComposeVersion stores v as the service's next version and
	// answers its number.
	AddComposeVersion(v ComposeVersion) (int, error)
}
