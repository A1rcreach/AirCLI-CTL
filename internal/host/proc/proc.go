// Package proc implements spi.Processes and spi.Ports on top of the
// /proc primitive (adapter/sys/procfs).
package proc

import (
	"errors"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/procfs"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Procs reads a proc filesystem mounted at Root ("" = /proc).
type Procs struct{ p procfs.Proc }

// New returns the adapter for the proc filesystem at root ("" = /proc).
func New(root string) *Procs { return &Procs{procfs.Proc{Root: root}} }

var (
	_ spi.Ports     = (*Procs)(nil)
	_ spi.Processes = (*Procs)(nil)
)

// Listening returns sorted unique listening TCP ports.
func (p *Procs) Listening() ([]int, error) { return p.p.Listening() }

// Process returns the identity and unit of a live process.
func (p *Procs) Process(pid uint32) (spi.ProcessInfo, error) {
	pi, err := p.p.Process(pid)
	if errors.Is(err, procfs.ErrNoProcess) {
		return spi.ProcessInfo{}, fmt.Errorf("process %d: %w", pid, fault.NotFound)
	}
	if err != nil {
		return spi.ProcessInfo{}, err
	}
	return spi.ProcessInfo{PID: pi.PID, UID: pi.UID, GID: pi.GID, Unit: pi.Unit}, nil
}

// Listeners returns listening sockets with their holders.
func (p *Procs) Listeners() ([]spi.Listener, error) {
	ls, err := p.p.Listeners()
	if err != nil {
		return nil, err
	}
	out := make([]spi.Listener, len(ls))
	for i, l := range ls {
		out[i] = spi.Listener{Port: l.Port, UID: l.UID, PID: l.PID, Unit: l.Unit}
	}
	return out, nil
}

// All lists live processes with their executables.
func (p *Procs) All() ([]spi.ProcessInfo, error) {
	ps, err := p.p.Processes()
	if err != nil {
		return nil, err
	}
	out := make([]spi.ProcessInfo, len(ps))
	for i, pi := range ps {
		out[i] = spi.ProcessInfo{PID: pi.PID, UID: pi.UID, GID: pi.GID, Unit: pi.Unit, Exe: pi.Exe}
	}
	return out, nil
}

// Paths reports exe, cwd and fd targets of pid.
func (p *Procs) Paths(pid uint32) ([]monitor.ObservedPath, error) {
	ls, err := p.p.Links(pid)
	if errors.Is(err, procfs.ErrNoProcess) {
		return nil, fmt.Errorf("process %d: %w", pid, fault.NotFound)
	}
	if err != nil {
		return nil, err
	}
	out := make([]monitor.ObservedPath, 0, len(ls))
	for _, l := range ls {
		src := monitor.FromFD
		switch {
		case l.Name == "exe":
			src = monitor.FromExe
		case l.Name == "cwd":
			src = monitor.FromCwd
		case !strings.HasPrefix(l.Target, "/"):
			continue // sockets, pipes, anon inodes
		}
		out = append(out, monitor.ObservedPath{Path: l.Target, Source: src, Detail: l.Name})
	}
	return out, nil
}
