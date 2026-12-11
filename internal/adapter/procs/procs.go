// Package procs implements port.Processes and port.Ports on top of the
// /proc primitive (adapter/sys/procfs).
package procs

import (
	"errors"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sys/procfs"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Procs reads a proc filesystem mounted at Root ("" = /proc).
type Procs struct{ p procfs.Proc }

// New returns the adapter for the proc filesystem at root ("" = /proc).
func New(root string) *Procs { return &Procs{procfs.Proc{Root: root}} }

var (
	_ port.Ports     = (*Procs)(nil)
	_ port.Processes = (*Procs)(nil)
)

// Listening returns sorted unique listening TCP ports.
func (p *Procs) Listening() ([]int, error) { return p.p.Listening() }

// Process returns the identity and unit of a live process.
func (p *Procs) Process(pid uint32) (port.ProcessInfo, error) {
	pi, err := p.p.Process(pid)
	if errors.Is(err, procfs.ErrNoProcess) {
		return port.ProcessInfo{}, fmt.Errorf("process %d: %w", pid, port.ErrNotFound)
	}
	if err != nil {
		return port.ProcessInfo{}, err
	}
	return port.ProcessInfo{PID: pi.PID, UID: pi.UID, GID: pi.GID, Unit: pi.Unit}, nil
}

// Listeners returns listening sockets with their holders.
func (p *Procs) Listeners() ([]port.Listener, error) {
	ls, err := p.p.Listeners()
	if err != nil {
		return nil, err
	}
	out := make([]port.Listener, len(ls))
	for i, l := range ls {
		out[i] = port.Listener{Port: l.Port, UID: l.UID, PID: l.PID, Unit: l.Unit}
	}
	return out, nil
}
