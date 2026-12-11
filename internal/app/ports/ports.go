// Package ports declares the interfaces the application layer needs from
// persistence and the operating system. Adapters in internal/store and
// internal/platform implement them; the composition root wires them.
package ports

import (
	"context"
	"errors"
	"syscall"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/sshkey"
)

// Store errors.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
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

// Tx is a transaction over all airctl state.
type Tx interface {
	GetService(name string) (service.Record, error)
	ListServices() ([]service.Record, error)
	// PutService inserts (expect=0) or compare-and-swaps (expect=current
	// revision); the stored revision becomes expect+1.
	PutService(r service.Record, expect int64) error
	DeleteService(name string, expect int64) error

	GetApproval(svc, kind string) (service.Approval, error)
	PutApproval(a service.Approval) error
	DeleteApproval(svc, kind string) error

	GetUnitBackup(svc string) (service.UnitBackup, error)
	PutUnitBackup(b service.UnitBackup) error
	DeleteUnitBackup(svc string) error

	ListGroups() ([]string, error)
	HasGroup(name string) (bool, error)
	AddGroup(name string, ts int64) error
	RemoveGroup(name string) error

	ListUsers() ([]account.Record, error)
	GetUser(name string) (account.Record, error)
	PutUser(r account.Record) error
	DeleteUser(name string) error

	ListKeys(user string) ([]sshkey.Record, error)
	GetKey(user, fp string) (sshkey.Record, error)
	PutKey(r sshkey.Record) error
	DeleteKey(user, fp string) error
	DeleteKeys(user string) error

	GetPolicy() (Policy, error)
	SetPolicy(p Policy) error

	InsertOp(op Operation) error
	UpdateOp(op Operation) error
	GetOp(id string) (Operation, error)
	UnfinishedOps() ([]Operation, error)
	CountOps() (OpCounts, error)

	AppendAudit(e audit.Entry) (audit.Entry, error) // assigns seq, prev, hash
	ListAudit(limit int) ([]audit.Entry, error)
	AllAudit() ([]audit.Entry, error)
	AuditHead() (seq int64, hash string, err error)

	AppendEvent(e Event) (Event, error)
	ListEvents(since int64, limit int) ([]Event, error)
}

// Clock abstracts time.
type Clock interface{ Now() time.Time }

// JobResult is a systemd job outcome.
type JobResult string

// UnitStatus is a structured unit state.
type UnitStatus struct {
	Name           string
	LoadState      string
	ActiveState    string
	SubState       string
	UnitFileState  string
	FragmentPath   string
	MainPID        uint32
	NRestarts      uint32
	ExecMainStatus int32
	User           string
	Group          string
	WorkingDir     string
	ExecStart      []string
}

// UnitEvent is a unit state change.
type UnitEvent struct {
	Unit        string
	ActiveState string
	SubState    string
	Kind        string // changed|new|removed
}

// UnitListEntry is one unit from a listing.
type UnitListEntry struct {
	Name        string
	ActiveState string
	SubState    string
	FileState   string
}

// Units is the systemd port (implemented over D-Bus).
type Units interface {
	Reload(ctx context.Context) error
	Start(ctx context.Context, unit string) (JobResult, error)
	Stop(ctx context.Context, unit string) (JobResult, error)
	Restart(ctx context.Context, unit string) (JobResult, error)
	ReloadOrRestart(ctx context.Context, unit string) (JobResult, error)
	Enable(ctx context.Context, unit string) error
	Disable(ctx context.Context, unit string) error
	Status(ctx context.Context, unit string) (UnitStatus, error)
	List(ctx context.Context, pattern string) ([]UnitListEntry, error)
	Watch(ctx context.Context, units []string) (<-chan UnitEvent, error)
	RunTransient(ctx context.Context, name string, argv []string, env []string) (JobResult, int32, error)
}

// UnitFiles reads/writes unit files and verifies them.
type UnitFiles interface {
	Dir() string
	Read(unit string) ([]byte, uint32, error) // content, mode
	Write(unit string, data []byte, mode uint32) error
	Remove(unit string) error
	Verify(ctx context.Context, unit string, data []byte) error
	Logs(ctx context.Context, unit string, lines int) ([]string, error)
}

// Accounts reads and changes local users and groups.
type Accounts interface {
	User(name string) (account.User, error)
	UserByUID(uid uint32) (account.User, error)
	Users() ([]account.User, error)
	Group(name string) (account.Group, error)
	Groups() ([]account.Group, error)
	GroupsOf(user string) ([]string, error)
	CreateUser(ctx context.Context, name string) error
	DeleteUser(ctx context.Context, name string) error
	SetShell(ctx context.Context, name, shell string) error
	CreateGroup(ctx context.Context, name string) error
	DeleteGroup(ctx context.Context, name string) error
	AddMember(ctx context.Context, group, user string) error
	RemoveMember(ctx context.Context, group, user string) error
	ReadSudoers(name string) ([]byte, bool, error)
	WriteSudoers(ctx context.Context, name string, content []byte) error
	RemoveSudoers(name string) error
}

// Cred identifies a process identity for privilege drop.
type Cred = syscall.Credential

// Dropped performs file work as another user (re-executed child process).
type Dropped interface {
	ReadKeys(ctx context.Context, cred Cred, home string) (string, bool, error)
	WriteKeys(ctx context.Context, cred Cred, home string, content string) error
	Tar(ctx context.Context, cred Cred, dir string, out interface{ Write([]byte) (int, error) }) error
}

// Files is root file access restricted to known locations (fd-based).
type Files interface {
	EnsureServiceDirs(root, target string, dirs []string, uid, gid int) error
	ReadFile(abs string, max int64) ([]byte, uint32, error)
	WriteFile(abs string, data []byte, mode uint32, uid, gid int) error
	CreateExcl(abs string, data []byte, mode uint32, uid, gid int) error
	Remove(abs string) error
	RemoveTree(abs string) error
	EnsureDir(abs string, mode uint32, uid, gid int) error
	AssertSealedChain(abs string) error
	AssertSealedTree(abs string) error
	OpenCreate(abs string, mode uint32, uid, gid int) (interface {
		Write([]byte) (int, error)
		Close() error
	}, error)
	Exists(abs string) (bool, error)
}

// Sshd validates and reads sshd configuration.
type Sshd interface {
	DropInPath() string
	Test(ctx context.Context) error
	Effective(ctx context.Context) (string, error)
}

// KeyGen generates key pairs.
type KeyGen interface {
	Generate(ctx context.Context, privPath, comment string) (pub string, err error)
}

// Ports lists listening TCP ports.
type Ports interface {
	Listening() ([]int, error)
}

// Containers reports docker container states.
type Containers interface {
	Running(ctx context.Context) (map[string]bool, error)
}

// Anchor writes the audit head to an external log (journald).
type Anchor interface {
	Write(seq int64, hash string) error
}
