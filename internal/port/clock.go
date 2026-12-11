package port

import (
	"time"
)

// Clock abstracts time. Production code reads the time only through a
// Clock (archtest rule clock); internal/adapter/clock is the one place
// that calls time.Now.
type Clock interface{ Now() time.Time }

// Anchor writes the audit head to an external log (journald).
type Anchor interface {
	Write(seq int64, hash string) error
}
