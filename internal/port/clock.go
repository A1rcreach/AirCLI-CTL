package port

import (
	"time"
)

// Clock abstracts time.
type Clock interface{ Now() time.Time }

// Anchor writes the audit head to an external log (journald).
type Anchor interface {
	Write(seq int64, hash string) error
}
