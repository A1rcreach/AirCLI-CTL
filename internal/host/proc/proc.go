// Package proc implements spi.Processes, spi.Ports and spi.Signaler on
// top of the /proc primitive (primitive/procfs) and process descriptors
// (primitive/pidfd).
package proc

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/pidfd"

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
	_ spi.Signaler  = (*Procs)(nil)
)

// Listening returns sorted unique listening TCP ports.
func (p *Procs) Listening() ([]int, error) { return p.p.Listening() }

// Process returns the identity and unit of a live process.
func (p *Procs) Process(pid uint32) (spi.ProcessInfo, error) {
	pi, err := p.p.Process(pid)
	if errors.Is(err, procfs.ErrNoProcess) {
		return spi.ProcessInfo{}, fault.User(fault.NotFound, "err.detail.host.process_not_found", map[string]string{"pid": fmt.Sprint(pid)}, "process %d: %v", pid, fault.NotFound)
	}
	if err != nil {
		return spi.ProcessInfo{}, err
	}
	return info(pi), nil
}

func info(pi procfs.ProcessInfo) spi.ProcessInfo {
	return spi.ProcessInfo{PID: pi.PID, PPID: pi.PPID, Start: pi.Start, Age: pi.Age, Comm: pi.Comm, UID: pi.UID, GID: pi.GID,
		Cgroup: pi.Cgroup, Unit: pi.Unit, Exe: pi.Exe}
}

func notFound(pid uint32, err error) error {
	if errors.Is(err, procfs.ErrNoProcess) {
		return fault.User(fault.NotFound, "err.detail.host.process_not_found", map[string]string{"pid": fmt.Sprint(pid)}, "process %d: %v", pid, fault.NotFound)
	}
	return err
}

// Snapshot reads how pid was started: its command line, directory,
// output targets and the names of its environment.
func (p *Procs) Snapshot(pid uint32) (spi.ProcessSnapshot, error) {
	pi, err := p.p.Process(pid)
	if err != nil {
		return spi.ProcessSnapshot{}, notFound(pid, err)
	}
	s := spi.ProcessSnapshot{ProcessInfo: info(pi)}
	if s.Argv, err = p.p.Cmdline(pid); err != nil {
		return s, notFound(pid, err)
	}
	ls, err := p.p.Links(pid)
	if err != nil {
		return s, notFound(pid, err)
	}
	for _, l := range ls {
		switch l.Name {
		case "exe":
			s.Exe = l.Target
		case "cwd":
			s.Cwd = l.Target
		case "fd 1":
			s.Stdout = l.Target
		case "fd 2":
			s.Stderr = l.Target
		}
	}
	env, err := p.p.Environ(pid)
	if err != nil {
		return s, notFound(pid, err)
	}
	s.EnvNames = slices.Sorted(maps.Keys(env))
	return s, nil
}

// Environ is the environment of pid, while it is the process started at
// start.
func (p *Procs) Environ(pid uint32, start uint64) (map[string]string, error) {
	if err := p.same(pid, start); err != nil {
		return nil, err
	}
	env, err := p.p.Environ(pid)
	if err != nil {
		return nil, notFound(pid, err)
	}
	return env, nil
}

// same refuses a pid that is not (or no longer) the process started at
// start.
func (p *Procs) same(pid uint32, start uint64) error {
	pi, err := p.p.Process(pid)
	if err != nil {
		return notFound(pid, err)
	}
	if pi.Start != start {
		return fault.User(fault.Conflict, "err.detail.host.process_another_process_now_started", map[string]string{"process": fmt.Sprint(pid), "started": fmt.Sprint(pi.Start), "want": fmt.Sprint(start)}, "process %d is another process now (started at %d, not %d)", pid, pi.Start, start)
	}
	return nil
}

// Stop stops ps: each is opened as a pidfd and checked against its
// start time before any signal, SIGTERM first, SIGKILL after grace.
func (p *Procs) Stop(ctx context.Context, ps []spi.ProcessID, grace time.Duration) error {
	var procs []*pidfd.Proc
	defer func() {
		for _, fd := range procs {
			fd.Close()
		}
	}()
	for i, x := range ps {
		fd, err := pidfd.Open(x.PID)
		if err == nil {
			err = p.same(x.PID, x.Start)
			if err != nil {
				fd.Close()
			}
		}
		switch {
		case err == nil:
			procs = append(procs, fd)
		case i == 0 && errors.Is(err, pidfd.ErrGone):
			return fault.User(fault.NotFound, "err.detail.host.process_not_found", map[string]string{"pid": fmt.Sprint(x.PID)}, "process %d: %v", x.PID, fault.NotFound)
		case i == 0:
			return err
		}
	}
	todo := procs
	for _, kill := range []bool{false, true} {
		for _, fd := range todo {
			signal := fd.Terminate
			if kill {
				signal = fd.Kill
			}
			if err := signal(); err != nil {
				return err
			}
		}
		if todo = pidfd.WaitAll(todo, grace); len(todo) == 0 {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		grace = killWait
	}
	return fault.User(fault.ServiceFailed, "err.detail.host.process_did_not_exit_after_sigkill", map[string]string{"process": fmt.Sprint(todo[0].PID)}, "process %d did not exit after SIGKILL", todo[0].PID)
}

// killWait is how long Stop waits for the processes SIGKILL was sent to.
const killWait = 5 * time.Second

// Listeners returns listening sockets with their holders.
func (p *Procs) Listeners() ([]spi.Listener, error) {
	ls, err := p.p.Listeners()
	if err != nil {
		return nil, err
	}
	out := make([]spi.Listener, len(ls))
	for i, l := range ls {
		out[i] = spi.Listener{Port: l.Port, UID: l.UID, PID: l.PID, Unit: l.Unit, Cgroup: l.Cgroup, Comm: l.Comm}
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
		out[i] = info(pi)
	}
	return out, nil
}

// Paths reports exe, cwd and fd targets of pid.
func (p *Procs) Paths(pid uint32) ([]spi.ProcessPath, error) {
	ls, err := p.p.Links(pid)
	if errors.Is(err, procfs.ErrNoProcess) {
		return nil, fault.User(fault.NotFound, "err.detail.host.process_not_found", map[string]string{"pid": fmt.Sprint(pid)}, "process %d: %v", pid, fault.NotFound)
	}
	if err != nil {
		return nil, err
	}
	out := make([]spi.ProcessPath, 0, len(ls))
	for _, l := range ls {
		src := spi.PathFD
		switch {
		case l.Name == "exe":
			src = spi.PathExe
		case l.Name == "cwd":
			src = spi.PathCwd
		case !strings.HasPrefix(l.Target, "/"):
			continue // sockets, pipes, anon inodes
		}
		out = append(out, spi.ProcessPath{Path: l.Target, Source: src, Detail: l.Name})
	}
	return out, nil
}
