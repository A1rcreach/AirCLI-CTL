package port

import (
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
)

// Clock abstracts time. Production code reads the time only through a
// Clock (archtest rule clock); internal/adapter/clock is the one place
// that calls time.Now.
type Clock interface{ Now() time.Time }

// ExecSink sends exec_log records to an external log (journald).
type ExecSink interface {
	// Write sends one exec_log record (seq, hash, phase, request, outcome).
	Write(e audit.Entry) error
}
