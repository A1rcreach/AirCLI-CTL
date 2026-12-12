package port

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/sshkey"
)

// Operation is one journal entry.
type Operation struct {
	ID string
	// Key is the idempotency key of the plan that started the operation
	// ("" for an operation the daemon started itself).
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
	Total, Committed, RolledBack, Unfinished int64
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
	ServiceRepo
	ApprovalRepo
	DriftRepo
	MonitorRepo
	NotificationRepo
	SecretRepo
	AccountRepo
	SSHKeyRepo
	PolicyRepo
	IdentityRepo
	OIDCRepo
	GatewayRepo
	SettingRepo
	OpRepo
	AuditRepo
	EventRepo
}

// ServiceRepo stores service records. Owned by app/service.
type ServiceRepo interface {
	GetService(name string) (service.Record, error)
	ListServices() ([]service.Record, error)
	// PutService inserts (expect=0) or compare-and-swaps (expect=current
	// revision); the stored revision becomes expect+1. It keeps the
	// secret bindings of the contract's credentials in step; a reference
	// to a secret that does not exist is ErrNotFound.
	PutService(r service.Record, expect int64) error
	DeleteService(name string, expect int64) error
}

// ApprovalRepo stores privilege approvals bound to a service. Owned by
// app/service/approval.
type ApprovalRepo interface {
	GetApproval(svc, kind string) (service.Approval, error)
	PutApproval(a service.Approval) error
	DeleteApproval(svc, kind string) error
}

// DriftRepo keeps the last drift found per service. Owned by app/reconcile.
type DriftRepo interface {
	GetDrift(svc string) (reconcile.State, error)
	ListDrift() ([]reconcile.State, error)
	PutDrift(s reconcile.State) error
	DeleteDrift(svc string) error
}

// StoredItem is a monitor item with its bookkeeping.
type StoredItem struct {
	monitor.Item
	FirstSeen, LastSeen, GoneAt int64
}

// StoredFinding is a monitor finding with its bookkeeping.
type StoredFinding struct {
	ID int64
	monitor.Finding
	FirstSeen, LastSeen, ResolvedAt int64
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

// MonitorRepo keeps what the monitor saw. Owned by app/monitor.
type MonitorRepo interface {
	// PutItems upserts the items seen at now; when full, items not seen
	// get gone_at=now.
	PutItems(items []monitor.Item, now int64, full bool) error
	ListItems(includeGone bool) ([]StoredItem, error)
	// PutFinding upserts an open finding by key; fresh reports whether a
	// new open finding was created (first sighting or recurrence).
	PutFinding(f monitor.Finding, now int64) (fresh bool, err error)
	// ResolveFindings resolves open findings last seen before cutoff,
	// optionally limited to kinds (nil = all).
	ResolveFindings(cutoff, now int64, kinds []monitor.FindingKind) (int, error)
	ListFindings(openOnly bool) ([]StoredFinding, error)
	AddScan(s MonitorScan) (int64, error)
	// LastScans returns the newest scans of a mode, newest first.
	LastScans(mode string, n int) ([]MonitorScan, error)
}

// NotificationRepo is the inbox. Owned by app/notify. Read marks are per
// reader; a reader only ever touches notifications visible to them.
type NotificationRepo interface {
	// UpsertNotification inserts, or for an existing dedupe key bumps
	// count/last_at and clears read marks (unread again for everyone).
	UpsertNotification(n notify.Notification) (notify.Notification, bool, error)
	ListNotifications(r NotifyReader, f NotifyFilter) ([]NotifyView, error)
	CountNotifications(r NotifyReader) (total, unread int64, err error)
	MarkRead(r NotifyReader, ids []int64, at int64) (int64, error)
	MarkUnread(r NotifyReader, ids []int64) (int64, error)
	MarkAllRead(r NotifyReader, at int64) (int64, error)
	RecordDelivery(id int64, channel, state, errText string, at int64) error
	PruneNotifications(before int64) (int64, error)
}

// AccountRepo stores managed users and groups. Owned by app/account.
type AccountRepo interface {
	ListGroups() ([]string, error)
	HasGroup(name string) (bool, error)
	AddGroup(name string, ts int64) error
	RemoveGroup(name string) error

	ListUsers() ([]account.Record, error)
	GetUser(name string) (account.Record, error)
	PutUser(r account.Record) error
	DeleteUser(name string) error
}

// SSHKeyRepo stores managed SSH keys. Owned by app/sshkey.
type SSHKeyRepo interface {
	ListKeys(user string) ([]sshkey.Record, error)
	GetKey(user, fp string) (sshkey.Record, error)
	PutKey(r sshkey.Record) error
	DeleteKey(user, fp string) error
	DeleteKeys(user string) error
}

// PolicyRepo stores the custom roles and their permissions. Owned by
// app/policy; app/authz reads it through a read-only view.
type PolicyRepo interface {
	ListRoles() ([]access.Role, error)
	// Role returns a custom role (ErrNotFound if none).
	Role(name string) (access.Role, error)
	PutRole(r access.Role) error
	// DeleteRole deletes a custom role and its permissions.
	DeleteRole(name string) error
	ListPermissions() ([]access.Permission, error)
	AddPermission(p access.Permission) (int64, error)
	DeletePermission(id int64) error
}

// OpRepo stores journal operations. Owned by app/journal.
type OpRepo interface {
	InsertOp(op Operation) error
	UpdateOp(op Operation) error
	GetOp(id string) (Operation, error)
	// OpByKey finds the operation a plan's idempotency key started
	// (fault.NotFound when there is none).
	OpByKey(key string) (Operation, error)
	UnfinishedOps() ([]Operation, error)
	CountOps() (OpCounts, error)
}

// AuditRepo stores the hash-chained audit log. Owned by app/audit.
type AuditRepo interface {
	AppendAudit(e audit.Entry) (audit.Entry, error) // assigns seq, prev, hash
	ListAudit(limit int) ([]audit.Entry, error)
	AllAudit() ([]audit.Entry, error)
	AuditHead() (seq int64, hash string, err error)
}

// EventRepo stores the machine event stream. Owned by app/event.
type EventRepo interface {
	AppendEvent(e Event) (Event, error)
	ListEvents(since int64, limit int) ([]Event, error)
}
