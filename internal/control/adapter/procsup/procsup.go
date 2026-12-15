// Package procsup supervises one child process of the CTL service: it
// starts it, waits until it is ready, reports every generation, and
// restarts it with a backoff when it ends (from MinBackoff doubling up to
// MaxBackoff, never giving up; a run that lasted Stable resets it). It
// knows nothing of the program it runs: the command of each generation,
// the readiness probe and the observer are the caller's. The child is in
// its own process group, gets SIGKILL when the CTL service dies
// (Pdeathsig) and is stopped by its exact process group only.
package procsup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/execx"
)

// Child is one generation's process: its command, environment and the
// files it inherits from descriptor 3 on; Meta is the caller's
// description of the generation (Current returns it); Release frees what
// the command made once the process ended (nil: nothing).
type Child struct {
	Argv    []string
	Env     []string
	Files   []*os.File
	Meta    any
	Release func()
}

// Observer hears what happens to the child.
type Observer interface {
	// Started: generation gen (process pid) is ready.
	Started(gen uint64, pid int)
	// Exited: the ready generation gen ended; status says how.
	Exited(gen uint64, pid int, status string)
	// Failed: generation gen could not be started or did not become
	// ready (it was stopped); retry is the wait before the next start.
	Failed(gen uint64, err error, retry time.Duration)
}

// Phases of the supervisor.
const (
	PhaseStarting = "starting"
	PhaseRunning  = "running"
	PhaseBackoff  = "backoff"
	PhaseStopped  = "stopped"
)

// Status is the supervisor's state.
type Status struct {
	Phase      string
	Generation uint64 // the generation running or last started
	PID        int    // 0 unless running
	StartedAt  time.Time
	Restarts   int // starts after the first one, since the last stable run
	RetryAt    time.Time
	LastExit   string
}

// Timing defaults.
const (
	DefaultMinBackoff   = time.Second
	DefaultMaxBackoff   = 5 * time.Minute
	DefaultStable       = time.Minute
	DefaultReadyTimeout = 15 * time.Second
	readyPause          = 100 * time.Millisecond
)

// Supervisor runs one child.
type Supervisor struct {
	// Command is the child of generation gen (from 1).
	Command func(gen uint64) (Child, error)
	// Ready probes a started generation; nil: ready once started.
	Ready func(ctx context.Context, gen uint64, meta any) error
	// Observer hears every generation (required).
	Observer Observer
	// Clock times the stable run and the next start (nil: the system's).
	Clock clock.Clock
	// Stderr receives the child's stderr (nil: this process's).
	Stderr io.Writer
	// Timing (0: the defaults).
	MinBackoff, MaxBackoff, Stable, ReadyTimeout time.Duration

	mu      sync.Mutex
	st      Status
	meta    any
	running bool
}

// now is the supervisor's clock (nil: the system's).
func (s *Supervisor) now() time.Time {
	if s.Clock == nil {
		return clock.System{}.Now()
	}
	return s.Clock.Now()
}

func or(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// Current is the ready generation and its Meta (ok false: none).
func (s *Supervisor) Current() (gen uint64, pid int, meta any, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running {
		return 0, 0, nil, false
	}
	return s.st.Generation, s.st.PID, s.meta, true
}

// Status is a copy of the state.
func (s *Supervisor) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.st.Phase == "" {
		return Status{Phase: PhaseStarting}
	}
	return s.st
}

func (s *Supervisor) set(f func(st *Status)) {
	s.mu.Lock()
	f(&s.st)
	s.mu.Unlock()
}

// Run supervises until ctx ends; the running child is then stopped.
func (s *Supervisor) Run(ctx context.Context) {
	var gen uint64
	var backoff time.Duration
	for ctx.Err() == nil {
		gen++
		started := s.now()
		s.set(func(st *Status) {
			if gen > 1 {
				st.Restarts++
			}
			st.Phase, st.Generation, st.PID, st.StartedAt, st.RetryAt = PhaseStarting, gen, 0, started, time.Time{}
		})
		p, child, err := s.start(ctx, gen)
		if err == nil {
			s.mu.Lock()
			s.running, s.meta = true, child.Meta
			s.st.Phase, s.st.PID = PhaseRunning, p.PID()
			s.mu.Unlock()
			s.Observer.Started(gen, p.PID())
			select {
			case <-p.Done():
			case <-ctx.Done():
				p.Stop()
			}
			status := exitStatus(p.Wait())
			s.mu.Lock()
			s.running, s.meta = false, nil
			s.st.PID, s.st.LastExit = 0, status
			s.mu.Unlock()
			release(child)
			if ctx.Err() != nil {
				break
			}
			s.Observer.Exited(gen, p.PID(), status)
		}
		if s.now().Sub(started) >= or(s.Stable, DefaultStable) {
			backoff = 0
			s.set(func(st *Status) { st.Restarts = 0 })
		}
		backoff = min(max(2*backoff, or(s.MinBackoff, DefaultMinBackoff)), or(s.MaxBackoff, DefaultMaxBackoff))
		s.set(func(st *Status) { st.Phase, st.RetryAt = PhaseBackoff, s.now().Add(backoff) })
		if err != nil {
			s.set(func(st *Status) { st.LastExit = err.Error() })
			s.Observer.Failed(gen, err, backoff)
		}
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
		case <-t.C:
		}
	}
	s.set(func(st *Status) { st.Phase, st.PID, st.RetryAt = PhaseStopped, 0, time.Time{} })
}

// start starts generation gen and waits until it is ready; a failure
// stops what was started and releases it.
func (s *Supervisor) start(ctx context.Context, gen uint64) (*execx.Process, Child, error) {
	child, err := s.Command(gen)
	if err != nil {
		return nil, Child{}, fmt.Errorf("generation %d: %w", gen, err)
	}
	stderr := s.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	p, err := execx.Start(context.WithoutCancel(ctx), child.Argv, execx.Options{Env: child.Env, ExtraFiles: child.Files, Stderr: stderr})
	if err != nil {
		release(child)
		return nil, Child{}, fmt.Errorf("generation %d: %w", gen, err)
	}
	if err := s.ready(ctx, p, gen, child.Meta); err != nil {
		p.Stop()
		release(child)
		return nil, Child{}, fmt.Errorf("generation %d (pid %d): %w", gen, p.PID(), err)
	}
	return p, child, nil
}

// ready polls the probe until it passes, the process ends or the
// timeout runs out.
func (s *Supervisor) ready(ctx context.Context, p *execx.Process, gen uint64, meta any) error {
	if s.Ready == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, or(s.ReadyTimeout, DefaultReadyTimeout))
	defer cancel()
	var err error
	for {
		if err = s.Ready(ctx, gen, meta); err == nil {
			return nil
		}
		select {
		case <-p.Done():
			return fmt.Errorf("ended before it was ready: %s", exitStatus(p.Wait()))
		case <-ctx.Done():
			return fmt.Errorf("not ready after %s: %w", or(s.ReadyTimeout, DefaultReadyTimeout), err)
		case <-time.After(readyPause):
		}
	}
}

func release(c Child) {
	if c.Release != nil {
		c.Release()
	}
}

// exitStatus says how a process ended.
func exitStatus(err error) string {
	if err == nil {
		return "exited 0"
	}
	var ee interface{ ExitCode() int }
	if errors.As(err, &ee) && ee.ExitCode() >= 0 {
		return fmt.Sprintf("exited %d", ee.ExitCode())
	}
	return err.Error()
}
