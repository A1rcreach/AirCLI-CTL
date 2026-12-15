package spi

// AnchorRecord is one exec_log record as an external log keeps it.
type AnchorRecord struct {
	Seq       int64
	Phase     string
	Op        string
	RequestID string
	Outcome   string
	Code      string
	Hash      string
}

// Anchor sends every exec_log record to a log outside the host agent's
// database (journald), so the hash chain can be checked against it.
type Anchor interface {
	Write(r AnchorRecord) error
}
