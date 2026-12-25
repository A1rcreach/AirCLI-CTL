// Package port holds the control plane's ports: interfaces and data
// types only. Adapters implement them; the application sees nothing else.
package port

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
)

// ErrStoreClosed is returned by the control store after Close.
// Callers match it with errors.Is; they must not inspect driver error text.
var ErrStoreClosed = errors.New("control store closed")

// Store runs transactions on the control service's database. Write runs fn in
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
	SealedRepo
	IdentityRepo
	PolicyRepo
	SettingRepo
	NotificationRepo
	CursorRepo
	EventRepo
	DriftRepo
	ServiceRepo
	ConfigVersionRepo
	PendingRepo
	HostAccountRepo
	SSHKeyRepo
	SecretRepo
	GatewayRepo
	CertRepo
	NodeRepo
	TelemetryRepo
	SSORepo
	JITRepo
	ACMERepo
	MonitorRepo
	DiscoveryRepo
	BackupRepo
	OutboxRepo
}

// CursorRepo keeps how far the control service has read a stream of the
// host agent (event_cursor).
type CursorRepo interface {
	// Cursor returns the last sequence read of a stream (0 when none).
	Cursor(stream string) (int64, error)
	PutCursor(stream string, seq, at int64) error
}

// The sources of an Event.
const (
	SourceAgent   = "agent"
	SourceControl = "control"
)

// Event is one entry of the merged event stream (event_stream): a daemon
// event copied in (SourceAgent, SourceSeq its daemon sequence) or a
// business event of the control service (SourceControl).
type Event struct {
	Seq       int64
	TS        int64
	Source    string
	SourceSeq int64
	Kind      string
	Subject   string
	Data      string
}

// EventRepo is the merged event stream. Owned by control/app/events and
// the host agent event reader (control/app/feed).
type EventRepo interface {
	// AppendEvent appends e; a host agent event already copied (same
	// SourceSeq) is ignored and reports false.
	AppendEvent(e Event) (bool, error)
	// ListEvents returns up to limit events after seq.
	ListEvents(since int64, limit int) ([]Event, error)
	// LatestEvents returns the newest limit events with since < seq <
	// before (before 0: no upper bound), oldest first.
	LatestEvents(since, before int64, limit int) ([]Event, error)
}

// AuditRepo is the audit chain's table.
type AuditRepo interface {
	// LastAudit returns the newest record (Seq 0 when there is none).
	LastAudit() (audit.Record, error)
	// InsertAudit appends r; r.Seq is the next seq.
	InsertAudit(r audit.Record) error
	// ListAudit returns records with seq > after, oldest first, at most limit (0 = all).
	ListAudit(after int64, limit int) ([]audit.Record, error)
	// QueryAudit returns the records f selects, newest first.
	QueryAudit(f AuditFilter) ([]audit.Record, error)
	// OpenIntents returns the intents at or below seq upTo that have no
	// result (index (request_id, phase)), oldest first.
	OpenIntents(upTo int64) ([]audit.Record, error)
	// Committed returns the committed write of a request whose result is
	// not recorded yet (request_commits; inserting a result record
	// deletes it). Done is false when there is none.
	Committed(requestID string) (Commit, error)
}

// Commit is what a request's one write transaction committed: Done, and
// the fault kind and message of the error the request failed with after
// committing ("" = success).
type Commit struct {
	Done   bool
	Kind   string
	Reason string
}

// DriftRepo keeps the drift the last reconcile pass found per service
// (reconcile_drift). Owned by control/app/reconcile.
type DriftRepo interface {
	ListDrift() ([]reconcile.State, error)
	PutDrift(s reconcile.State) error
	DeleteDrift(svc string) error
}

// AuditFilter selects audit records, newest first: by Phase, User, Op
// (OpPrefix: every operation under it), Target, Via, RequestID (see
// below), Outcome (an intent's decision
// or a result's outcome), Since <= ts < Until (0: open), seq < Before
// (0: the newest), at most Limit.
type AuditFilter struct {
	Phase    string
	User     string
	Op       string
	OpPrefix bool
	Outcome  string
	// Target is the resource (exact), Via the channel and its named
	// channels (via "web" matches "web:x" too), RequestID one request.
	Target    string
	Via       string
	RequestID string
	Since     int64
	Until     int64
	Before    int64
	Limit     int
}

// OutboxEnqueueRepo writes an outbox record inside a module's own write transaction.
type OutboxEnqueueRepo interface {
	EnqueueOutbox(rec outbox.Record) error
}

// OutboxRepo stores transactional outbox records in ctl.db.
type OutboxRepo interface {
	OutboxEnqueueRepo
	ClaimDueOutbox(now int64, leaseToken string, leaseUntil int64, limit int) ([]outbox.Record, error)
	MarkOutboxSent(id, leaseToken string, now int64) error
	MarkOutboxRetry(id, leaseToken string, attempts int, nextAttemptAt int64, lastErr string, now int64) error
	MarkOutboxDead(id, leaseToken string, attempts int, lastErr string, now int64) error
	ResetLeasedOutbox(now int64) (int64, error)
}
