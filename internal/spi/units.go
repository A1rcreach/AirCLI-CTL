package spi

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
	// ReloadedUsec is when the latest reload of a service started: the
	// newest start time over all its ExecReload= commands (realtime
	// microseconds, 0 = never reloaded).
	ReloadedUsec uint64
	// LoadError is why the unit failed to load ("" when it loaded).
	LoadError string
	// CanReload says the unit has a reload command.
	CanReload bool
	// Resource counters of a service (math.MaxUint64 = not kept: resource
	// accounting is off or the service has no cgroup yet).
	CPUUsageNSec, MemoryCurrent, MemoryMax, TasksCurrent, IOReadBytes, IOWriteBytes uint64
	// TriggeredBy names units that trigger this unit (e.g. .socket units for
	// socket activation); SocketPorts are the TCP ports configured on those
	// .socket units.
	TriggeredBy []string
	SocketPorts []int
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
	Start(ctx context.Context, unit string) (JobResult, error)
	Stop(ctx context.Context, unit string) (JobResult, error)
	Restart(ctx context.Context, unit string) (JobResult, error)
	ReloadOrRestart(ctx context.Context, unit string) (JobResult, error)
	Reload(ctx context.Context, unit string) (JobResult, error)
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

// TransientRunner runs commands as transient units: RunTransient a
// command to its end (apt.install), StartTransient a long-running one
// (a process an adoption stopped, started again on rollback).
type TransientRunner interface {
	RunTransient(ctx context.Context, name string, argv []string, env []string) (JobResult, int32, error)
	StartTransient(ctx context.Context, name string, s Transient) error
}

// Transient is a long-running transient unit: the command,
// its directory and identity, its environment ("K=V") and the files its
// output is appended to ("" = the journal).
type Transient struct {
	Argv           []string
	Dir            string
	UID, GID       uint32
	Env            []string
	Stdout, Stderr string
}

// Units is everything the systemd adapter implements; only the
// composition root holds it.
type Units interface {
	UnitControl
	UnitObserver
	TransientRunner
}

// UnitFiles keeps airctl's files for a unit under the admin unit
// directory: the drop-in <dir>/<unit>.d/50-airctl.conf holding every
// setting airctl overrides, and, only for a unit that has no fragment of
// its own (airctl's native services), a minimal base unit <dir>/<unit>
// that carries nothing but airctl's marker, a Description and [Install].
// Vendor units are never written. Implemented by adapter/unitfile.
type UnitFiles interface {
	Dir() string
	// DropInPath is the path of airctl's drop-in of unit.
	DropInPath(unit string) string
	// Read returns airctl's drop-in of unit and its mode.
	Read(unit string) ([]byte, uint32, error)
	// Write atomically writes airctl's drop-in (root, 0644); with base it
	// also makes sure a fragment exists: airctl's base unit is written
	// unless a unit file is already there.
	Write(unit string, dropIn []byte, base bool) error
	// Remove deletes airctl's drop-in (and the .d directory once empty)
	// and airctl's base unit; other files are left alone.
	Remove(unit string) error
	// Verify checks the fragment at fragment ("" = airctl's base unit or
	// the admin unit file already there) together with dropIn.
	Verify(ctx context.Context, unit, fragment string, dropIn []byte) error
	// Logs reads the unit's journal.
	Logs(ctx context.Context, unit string, q LogQuery) (LogChunk, error)
}
