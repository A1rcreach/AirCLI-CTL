package port

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/sshkey"
)

// Policy is the admin policy.
type Policy struct {
	AdminGroups []string `json:"admin_groups"`
	AdminUsers  []string `json:"admin_users"`
}

// Operation is one journal entry.
type Operation struct {
	ID           string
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
	OriginalRepo
	DriftRepo
	SecretRepo
	AccountRepo
	KeyRepo
	PolicyRepo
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

// ApprovalRepo stores privilege approvals bound to a service. Owned by app/service.
type ApprovalRepo interface {
	GetApproval(svc, kind string) (service.Approval, error)
	PutApproval(a service.Approval) error
	DeleteApproval(svc, kind string) error
}

// OriginalRepo keeps the original text of adopted external units (undo
// material for restore). Owned by app/service.
type OriginalRepo interface {
	GetOriginal(svc string) (service.ArtifactOriginal, error)
	PutOriginal(o service.ArtifactOriginal) error
	DeleteOriginal(svc string) error
}

// DriftRepo keeps the last drift found per service. Owned by app/reconcile.
type DriftRepo interface {
	GetDrift(svc string) (reconcile.State, error)
	ListDrift() ([]reconcile.State, error)
	PutDrift(s reconcile.State) error
	DeleteDrift(svc string) error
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

// KeyRepo stores managed SSH keys. Owned by app/keys.
type KeyRepo interface {
	ListKeys(user string) ([]sshkey.Record, error)
	GetKey(user, fp string) (sshkey.Record, error)
	PutKey(r sshkey.Record) error
	DeleteKey(user, fp string) error
	DeleteKeys(user string) error
}

// PolicyRepo stores the admin lists and the group grants. Owned by
// app/policy (read) and the policy operations (write).
type PolicyRepo interface {
	GetPolicy() (Policy, error)
	SetPolicy(p Policy) error
	ListGrants() ([]access.GroupGrant, error)
	AddGrant(g access.GroupGrant) (int64, error)
	DeleteGrant(id int64) error
}

// OpRepo stores journal operations. Owned by app/journal.
type OpRepo interface {
	InsertOp(op Operation) error
	UpdateOp(op Operation) error
	GetOp(id string) (Operation, error)
	UnfinishedOps() ([]Operation, error)
	CountOps() (OpCounts, error)
}

// AuditRepo stores the hash-chained audit log. Owned by the dispatcher.
type AuditRepo interface {
	AppendAudit(e audit.Entry) (audit.Entry, error) // assigns seq, prev, hash
	ListAudit(limit int) ([]audit.Entry, error)
	AllAudit() ([]audit.Entry, error)
	AuditHead() (seq int64, hash string, err error)
}

// EventRepo stores the machine event stream. Owned by app/system.
type EventRepo interface {
	AppendEvent(e Event) (Event, error)
	ListEvents(since int64, limit int) ([]Event, error)
}
