package port

// IDs makes identifiers and secrets.
type IDs interface {
	// New returns a fresh identifier that sorts by creation time.
	New() string
	// Token returns a fresh random secret (hex).
	Token() string
}
