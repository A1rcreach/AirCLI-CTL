package spi

import (
	"context"
)

// Ports lists listening TCP ports.
type Ports interface {
	Listening() ([]int, error)
}

// ProcessInfo is a live process from /proc.
type ProcessInfo struct {
	PID  uint32
	UID  uint32 // real uid
	GID  uint32 // real gid
	Unit string // systemd unit of its cgroup ("" = none)
	Exe  string // executable path (All only; "" when unreadable)
}

// Listener is one listening TCP socket and a process holding it (one
// entry per holder; PID 0 when no holder was found).
type Listener struct {
	Port int
	UID  uint32 // socket owner
	PID  uint32
	Unit string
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
}

// Containers reports docker container states.
type Containers interface {
	Running(ctx context.Context) (map[string]bool, error)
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
