package port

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
}

// Containers reports docker container states.
type Containers interface {
	Running(ctx context.Context) (map[string]bool, error)
}
