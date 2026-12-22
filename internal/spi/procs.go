package spi

import (
	"context"
	"time"
)

// Ports lists listening TCP ports.
type Ports interface {
	Listening() ([]int, error)
}

// ProcessInfo is a live process from /proc.
type ProcessInfo struct {
	PID  uint32
	PPID uint32
	// Start is the start time (clock ticks after boot): with PID it names
	// one process, a later one reusing the PID has another.
	Start  uint64
	Age    time.Duration
	Comm   string // the command name
	UID    uint32 // real uid
	GID    uint32 // real gid
	Cgroup string // unified cgroup path
	Unit   string // systemd unit of its cgroup ("" = none)
	Exe    string // executable path (All and Snapshot only; "" when unreadable)
}

// ProcessSnapshot is a live process as an adoption takes it over: how
// it was started and where its output goes. Environment values are not
// in it (Environ reads them, inside the host agent only).
type ProcessSnapshot struct {
	ProcessInfo
	Argv     []string
	Cwd      string
	Stdout   string // the target of descriptor 1 (a path, "pipe:[…]", …)
	Stderr   string
	EnvNames []string // sorted
}

// Listener is one listening TCP socket and a process holding it (one
// entry per holder; PID 0 when no holder was found).
type Listener struct {
	Port   int
	UID    uint32 // socket owner
	PID    uint32
	Unit   string
	Cgroup string // unified cgroup path of the holding process ("" = none)
	Comm   string // command name (/proc/<pid>/stat field 2; "" = none)
}

// Processes inspects processes and socket ownership (/proc).
type Processes interface {
	Process(pid uint32) (ProcessInfo, error)
	Listeners() ([]Listener, error)
	// All lists live processes with their executables.
	All() ([]ProcessInfo, error)
	// Paths reports a process's exe, cwd and fd targets (readlink only;
	// nothing is opened).
	Paths(pid uint32) ([]ProcessPath, error)
	// Snapshot reads how pid was started.
	Snapshot(pid uint32) (ProcessSnapshot, error)
	// Environ is the environment pid started with; fault.Conflict when
	// pid is no longer the process started at start.
	Environ(pid uint32, start uint64) (map[string]string, error)
}

// ProcessID names one process: its PID and its start time.
type ProcessID struct {
	PID   uint32
	Start uint64
}

// Signaler stops processes (pidfd: a signal never reaches a later
// process that reused the PID).
type Signaler interface {
	// Stop sends SIGTERM to every process of ps, waits up to grace for
	// them to exit and kills those left with SIGKILL. ps[0] must still be
	// the process it names (fault.Conflict otherwise); another that exited
	// or was replaced since is skipped.
	Stop(ctx context.Context, ps []ProcessID, grace time.Duration) error
}

// PathSource is where a process path was read.
type PathSource string

const (
	PathExe PathSource = "process.exe"
	PathCwd PathSource = "process.cwd"
	PathFD  PathSource = "process.fd"
)

// ProcessPath is a path a process uses.
type ProcessPath struct {
	Path   string
	Source PathSource
	Detail string // "fd 7"; never content
}
