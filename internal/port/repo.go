package port

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
)

// Operation is one journal entry.
type Operation struct {
	ID string
	// Key is the idempotency key of the plan that started the operation
	// ("" for an operation the host agent started itself).
	Key          string
	Type         string
	Subject      string
	State        string
	Plan         string // JSON
	Undo         string // JSON
	PrincipalUID uint32
	Error        string
	CreatedAt    int64
	UpdatedAt    int64
}

// Event is one recorded event.
type Event struct {
	Seq     int64
	TS      int64
	Kind    string
	Subject string
	Data    string
}

// OpCounts summarizes the journal.
type OpCounts struct {
	Total, Committed, RolledBack, RollbackFailed, Unfinished int64
}

// Store runs transactions.
// Reader runs fn in one read transaction over the repositories R a
// consumer was granted.
type Reader[R any] interface {
	Read(ctx context.Context, fn func(R) error) error
}

// UnitOfWork runs fn in one transaction over the repositories R a
// consumer was granted (a module sees only its own repositories, never
// the whole Tx; the composition root scopes the Store to R).
type UnitOfWork[R any] interface {
	Reader[R]
	Write(ctx context.Context, fn func(R) error) error
}

// Store is the transaction runner over all state. Only the composition
// root holds it; it scopes it to each consumer as a UnitOfWork.
type Store interface {
	Read(ctx context.Context, fn func(Tx) error) error
	Write(ctx context.Context, fn func(Tx) error) error
}

// Tx is one transaction over all airctl state: the composition of the
// aggregate repositories. Use cases depend on the narrowest repository
// they need; only the transaction runner hands out the full Tx.
type Tx interface {
	RegistryRepo
	MonitorRepo
	LayoutRepo
	OpRepo
	AuditRepo
	EventRepo
	OwnedRepo
	TaskRepo
	OutboxRepo
}

// StoredItem is a monitor item with its bookkeeping.
type StoredItem struct {
	monitor.Item
	FirstSeen, LastSeen, GoneAt int64
}

// MonitorScan is one scan's record.
type MonitorScan struct {
	ID                  int64
	Mode                string // full|incremental|check
	StartedAt, Finished int64
	Complete            bool
	Entries, Findings   int
	Error               string
}

// MonitorRepo keeps what the monitor saw of the machine: items and scans
// (the findings are the control plane's). Owned by app/monitor.
type MonitorRepo interface {
	// PutItems upserts the items seen at now; when full, items not seen
	// get gone_at=now.
	PutItems(items []monitor.Item, now int64, full bool) error
	ListItems(includeGone bool) ([]StoredItem, error)
	AddScan(s MonitorScan) (int64, error)
	// LastScans returns the newest scans of a mode, newest first.
	LastScans(mode string, n int) ([]MonitorScan, error)
}

// LayoutRepo stores the service roots (domain/layout). Owned by
// app/layout.
type LayoutRepo interface {
	// ServiceRoots reads the configured roots; ok is false when none were
	// ever configured (the layout's defaults apply).
	ServiceRoots() (roots []layout.ServiceRoot, ok bool, err error)
	PutServiceRoots(roots []layout.ServiceRoot) error
}

// OpRepo stores journal operations. Owned by app/journal.
type OpRepo interface {
	InsertOp(op Operation) error
	UpdateOp(op Operation) error
	GetOp(id string) (Operation, error)
	// OpByKey finds the operation a plan's idempotency key started.
	// Returns (zero, false, nil) when no operation matches.
	OpByKey(key string) (Operation, bool, error)
	UnfinishedOps() ([]Operation, error)
	CountOps() (OpCounts, error)
}

// AuditRepo stores the hash-chained execution log (exec_log): an intent
// record before every request runs and a result record after it. Owned
// by app/audit.
type AuditRepo interface {
	AppendAudit(e audit.Entry) (audit.Entry, error) // assigns seq, prev, hash
	// QueryAudit returns the records f selects, newest first.
	QueryAudit(f AuditFilter) ([]audit.Entry, error)
	AllAudit() ([]audit.Entry, error)
	// AuditAfter returns records with seq > seq, oldest first, at most limit.
	AuditAfter(seq int64, limit int) ([]audit.Entry, error)
	// OpenIntents returns the intents that have no result (index
	// (request_id, phase)), oldest first.
	OpenIntents() ([]audit.Entry, error)
	// JournaledSeq is the last seq sent to journald; SetJournaledSeq moves it.
	JournaledSeq() (int64, error)
	SetJournaledSeq(seq int64) error
	// PlanAuditSeq is the seq of the record that audited the plan.apply
	// request which ran operation opID (0 when there is none).
	PlanAuditSeq(opID string) (int64, error)
}

// EventRepo stores the machine event stream. Owned by app/event.
type EventRepo interface {
	AppendEvent(e Event) (Event, error)
	ListEvents(since int64, limit int) ([]Event, error)
	// PruneEvents drops the events through seq (acked by the control service).
	PruneEvents(through int64) error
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

// TaskOutcome is the durable terminal state of a long extension task.
type TaskOutcome struct {
	TaskID    string
	State     string
	Error     string
	UpdatedAt int64
}

// TaskRepo stores durable task terminal states alongside outbox events.
// PutTaskOutcome is first-terminal-wins (immutable once written).
type TaskRepo interface {
	PutTaskOutcome(o TaskOutcome) error
	GetTaskOutcome(taskID string) (TaskOutcome, bool, error)
}

// OutboxRepo stores transactional outbox records in the host agent database.
type OutboxRepo interface {
	EnqueueOutbox(rec outbox.Record) error
	ClaimDueOutbox(now int64, leaseToken string, leaseUntil int64, limit int) ([]outbox.Record, error)
	MarkOutboxSent(id, leaseToken string, now int64) error
	MarkOutboxRetry(id, leaseToken string, attempts int, nextAttemptAt int64, lastErr string, now int64) error
	MarkOutboxDead(id, leaseToken string, attempts int, lastErr string, now int64) error
	ResetLeasedOutbox(now int64) (int64, error)
}
