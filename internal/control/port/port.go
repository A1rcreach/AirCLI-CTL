// Package port holds the control plane's ports: interfaces and data
// types only. Adapters implement them; the application sees nothing else.
package port

import (
	"context"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
)

// Clock reads the time.
type Clock interface{ Now() time.Time }

// Store runs transactions on the CTL service's database. Write runs fn in
// one write transaction (committed when fn returns nil).
type Store interface {
	Read(ctx context.Context, fn func(Tx) error) error
	Write(ctx context.Context, fn func(Tx) error) error
}

// UnitOfWork runs transactions on a module's view R of the database: a
// module sees only the repositories it owns, never the whole Tx.
type UnitOfWork[R any] interface {
	Read(ctx context.Context, fn func(R) error) error
	Write(ctx context.Context, fn func(R) error) error
}

// Tx is one transaction: the repositories of every control module. A
// module sees only its own repository (the composition root narrows Tx).
type Tx interface {
	AuditRepo
	AccountRepo
}

// Account is an account of the CTL service's account store, as the
// entry needs it to resolve a local caller.
type Account struct {
	User     string
	HostUID  uint32
	Disabled bool
}

// AccountRepo is the account table.
type AccountRepo interface {
	// AccountByUID finds the account bound to a host uid (fault.NotFound
	// when none is).
	AccountByUID(uid uint32) (Account, error)
}

// AuditRepo is the audit chain's table.
type AuditRepo interface {
	// LastAudit returns the newest record (Seq 0 when there is none).
	LastAudit() (audit.Record, error)
	// InsertAudit appends r; r.Seq is the next seq.
	InsertAudit(r audit.Record) error
	// ListAudit returns records with seq > after, oldest first, at most limit (0 = all).
	ListAudit(after int64, limit int) ([]audit.Record, error)
}
