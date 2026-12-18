// Package pidfd signals processes through process file descriptors
// (pidfd_open, pidfd_send_signal): once open, a descriptor keeps naming
// the same process even when its PID is reused, so a signal never
// reaches a later process. It knows nothing about which processes may be
// signalled; callers decide.
package pidfd

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// ErrGone reports a process that no longer exists.
var ErrGone = errors.New("process gone")

// Proc is an open descriptor of one process.
type Proc struct {
	fd  int
	PID uint32
}

// Open opens a descriptor of pid. The caller then checks the process is
// the one it means (its start time) before signalling it.
func Open(pid uint32) (*Proc, error) {
	fd, err := unix.PidfdOpen(int(pid), 0)
	if errors.Is(err, unix.ESRCH) {
		return nil, fmt.Errorf("process %d: %w", pid, ErrGone)
	}
	if err != nil {
		return nil, fmt.Errorf("pidfd_open %d: %w", pid, err)
	}
	return &Proc{fd: fd, PID: pid}, nil
}

// Close closes the descriptor.
func (p *Proc) Close() error { return unix.Close(p.fd) }

// Terminate sends SIGTERM.
func (p *Proc) Terminate() error { return p.signal(unix.SIGTERM) }

// Kill sends SIGKILL.
func (p *Proc) Kill() error { return p.signal(unix.SIGKILL) }

// signal sends sig; a process that already exited is no error.
func (p *Proc) signal(sig unix.Signal) error {
	err := unix.PidfdSendSignal(p.fd, sig, nil, 0)
	if err == nil || errors.Is(err, unix.ESRCH) {
		return nil
	}
	return fmt.Errorf("pidfd_send_signal %d: %w", p.PID, err)
}

// Exited reports whether the process has exited.
func (p *Proc) Exited() bool { return len(poll([]*Proc{p}, 0)) > 0 }

// step is the slice WaitAll polls in.
const step = 50 * time.Millisecond

// WaitAll waits about d (in slices of 50ms, cut short when a process
// exits) for every process to exit and returns those still running.
func WaitAll(ps []*Proc, d time.Duration) []*Proc {
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		left := ps[:0:0]
		for _, p := range ps {
			if !p.Exited() {
				left = append(left, p)
			}
		}
		if ps = left; len(ps) == 0 {
			return ps
		}
		select {
		case <-timer.C:
			return ps
		default:
		}
		poll(ps, step)
	}
}

// poll waits up to d for any of ps to exit and returns those that did.
func poll(ps []*Proc, d time.Duration) []*Proc {
	fds := make([]unix.PollFd, len(ps))
	for i, p := range ps {
		fds[i] = unix.PollFd{Fd: int32(p.fd), Events: unix.POLLIN}
	}
	if _, err := unix.Poll(fds, int(d/time.Millisecond)); err != nil {
		return nil // EINTR: the caller polls again
	}
	var out []*Proc
	for i, f := range fds {
		if f.Revents&unix.POLLIN != 0 {
			out = append(out, ps[i])
		}
	}
	return out
}
