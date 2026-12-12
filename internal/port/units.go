package port

import (
	"context"
)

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
	DropInPaths    []string
}

// UnitEvent kinds.
const (
	UnitChanged    = "changed" // PropertiesChanged on a watched unit
	UnitJob        = "job"     // JobRemoved for a watched unit (Result set)
	UnitFilesEvent = "files"   // UnitFilesChanged (manager-wide; Unit empty)
)

// UnitEvent is a unit state change.
type UnitEvent struct {
	Unit        string
	ActiveState string
	SubState    string
	Result      string
	Kind        string
}

// UnitListEntry is one unit from a listing.
type UnitListEntry struct {
	Name        string
	ActiveState string
	SubState    string
	FileState   string
}

// The systemd port (implemented over D-Bus) is split by consumer.

// UnitControl drives unit jobs (the systemd backend, sshd, install).
type UnitControl interface {
	// DaemonReload makes systemd re-read unit files (daemon-reload).
	DaemonReload(ctx context.Context) error
	// ReloadUnit asks a running unit to reload its configuration
	// (ExecReload=) and waits for the job; an inactive unit is an error.
	ReloadUnit(ctx context.Context, unit string) (JobResult, error)
	Start(ctx context.Context, unit string) (JobResult, error)
	Stop(ctx context.Context, unit string) (JobResult, error)
	Restart(ctx context.Context, unit string) (JobResult, error)
	ReloadOrRestart(ctx context.Context, unit string) (JobResult, error)
	Enable(ctx context.Context, unit string) error
	Disable(ctx context.Context, unit string) error
	Status(ctx context.Context, unit string) (UnitStatus, error)
}

// UnitObserver reads unit state and follows its changes (monitor, the
// unit-event watcher, "service list --all").
type UnitObserver interface {
	Status(ctx context.Context, unit string) (UnitStatus, error)
	List(ctx context.Context, pattern string) ([]UnitListEntry, error)
	Watch(ctx context.Context, units []string) (<-chan UnitEvent, error)
}

// TransientRunner runs a command as a transient unit (apt.install).
type TransientRunner interface {
	RunTransient(ctx context.Context, name string, argv []string, env []string) (JobResult, int32, error)
}

// Units is everything the systemd adapter implements; only the
// composition root holds it.
type Units interface {
	UnitControl
	UnitObserver
	TransientRunner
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
