package port

import "github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"

// ExecSink sends exec_log records to an external log (journald).
type ExecSink interface {
	// Write sends one exec_log record (seq, hash, phase, request, outcome).
	Write(e audit.Entry) error
}
