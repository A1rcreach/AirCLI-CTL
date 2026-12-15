// Package procsup supervises one child process of the control service: it
// starts it, waits until it is ready, reports every generation, and
// restarts it with a backoff when it ends (from MinBackoff doubling up to
// MaxBackoff, never giving up; a run that lasted Stable resets it). It
// knows nothing of the program it runs: the command of each generation,
// the readiness probe and the observer are the caller's. The child is in
// its own process group, gets SIGKILL when the control service dies
// (Pdeathsig) and is stopped by its exact process group only.
//
// When the executable it watches (Watch) is replaced, the supervisor
// hands over without a gap: it starts the next generation beside the
// running one, which keeps serving, lets the caller load and check it
// (Gate), makes it current, and asks the old one to stop gracefully
// (Drain), killing it after Grace. A replacement counts once two checks
// in a row see the same new file (not one being written); a handover that
// failed is not tried again until the file changes again.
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
	// Upgraded: generation gen (process pid) took over from old after
	// Watch was replaced; old is draining.
	Upgraded(old, gen uint64, pid int)
	// UpgradeFailed: generation gen did not take over (it was stopped);
	// old keeps running.
	UpgradeFailed(old, gen uint64, err error)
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
	DefaultPoll         = 10 * time.Second
	DefaultGrace        = 35 * time.Second
	readyPause          = 100 * time.Millisecond
	drainTimeout        = 5 * time.Second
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
	// Watch is the executable whose replacement starts a handover ("":
	// none), checked every Poll.
	Watch string
	// Gate makes the new generation of a handover the one in service: the
	// caller loads and checks it, then calls commit while nothing else
	// uses the current generation; an error stops the new generation and
	// the old one stays (nil: commit at once).
	Gate func(ctx context.Context, gen uint64, meta any, commit func()) error
	// Drain asks a generation that was handed over to stop gracefully
	// (nil: it is stopped); after Grace it is killed.
	Drain func(ctx context.Context, gen uint64, meta any) error
	// Timing (0: the defaults).
	MinBackoff, MaxBackoff, Stable, ReadyTimeout, Poll, Grace time.Duration

	mu      sync.Mutex
	st      Status
	meta    any
	running bool
	last    uint64         // the last generation number given out
	retired sync.WaitGroup // generations draining after a handover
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

// next is the next generation number.
func (s *Supervisor) next() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last++
	return s.last
}

// Run supervises until ctx ends; the running child (and any draining
// one) is then stopped.
func (s *Supervisor) Run(ctx context.Context) {
	defer s.retired.Wait()
	var backoff time.Duration
	for ctx.Err() == nil {
		gen := s.next()
		started := s.now()
		s.set(func(st *Status) {
			if gen > 1 {
				st.Restarts++
			}
			st.Phase, st.Generation, st.PID, st.StartedAt, st.RetryAt = PhaseStarting, gen, 0, started, time.Time{}
		})
		at := s.stat()
		p, child, err := s.start(ctx, gen)
		if err == nil {
			s.mu.Lock()
			s.running, s.meta = true, child.Meta
			s.st.Phase, s.st.PID = PhaseRunning, p.PID()
			s.mu.Unlock()
			s.Observer.Started(gen, p.PID())
			p, child, gen = s.serve(ctx, p, child, gen, at)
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

// serve waits until the running generation ends (or ctx does: it is
// then stopped), handing it over to a new generation whenever Watch is
// replaced; it returns the generation that ended.
func (s *Supervisor) serve(ctx context.Context, p *execx.Process, c Child, gen uint64, at os.FileInfo) (*execx.Process, Child, uint64) {
	var tick <-chan time.Time
	if s.Watch != "" {
		t := time.NewTicker(or(s.Poll, DefaultPoll))
		defer t.Stop()
		tick = t.C
	}
	var seen, failed os.FileInfo
	for {
		select {
		case <-p.Done():
			return p, c, gen
		case <-ctx.Done():
			p.Stop()
			return p, c, gen
		case <-tick:
		}
		cur := s.stat()
		if cur == nil || same(cur, at) || same(cur, failed) {
			seen = nil
			continue
		}
		if !same(cur, seen) {
			seen = cur // seen once: maybe still being written
			continue
		}
		seen = nil
		np, nc, ngen, err := s.handover(ctx, p, c, gen)
		if err != nil {
			failed = cur
			continue
		}
		p, c, gen, at = np, nc, ngen, cur
	}
}

// handover starts the next generation beside old, gates it, makes it
// current and retires old; on failure the new one is stopped and old
// stays.
func (s *Supervisor) handover(ctx context.Context, old *execx.Process, oc Child, ogen uint64) (*execx.Process, Child, uint64, error) {
	gen := s.next()
	p, c, err := s.start(ctx, gen)
	if err != nil {
		s.Observer.UpgradeFailed(ogen, gen, err)
		return nil, Child{}, 0, err
	}
	committed := false
	commit := func() {
		if committed {
			return
		}
		committed = true
		s.mu.Lock()
		s.meta = c.Meta
		s.st.Generation, s.st.PID, s.st.StartedAt = gen, p.PID(), s.now()
		s.mu.Unlock()
	}
	if s.Gate != nil {
		err = s.Gate(ctx, gen, c.Meta, commit)
	}
	if err != nil && !committed {
		p.Stop()
		release(c)
		err = fmt.Errorf("generation %d (pid %d): %w", gen, p.PID(), err)
		s.Observer.UpgradeFailed(ogen, gen, err)
		return nil, Child{}, 0, err
	}
	commit()
	s.Observer.Upgraded(ogen, gen, p.PID())
	s.retired.Add(1)
	go s.retire(ctx, old, oc, ogen)
	return p, c, gen, nil
}

// retire drains a generation that was handed over: Drain, then up to
// Grace for it to end, then its process group is killed; it is released
// once it ended.
func (s *Supervisor) retire(ctx context.Context, p *execx.Process, c Child, gen uint64) {
	defer s.retired.Done()
	drained := false
	if s.Drain != nil {
		dctx, cancel := context.WithTimeout(ctx, drainTimeout)
		drained = s.Drain(dctx, gen, c.Meta) == nil
		cancel()
	}
	if drained {
		t := time.NewTimer(or(s.Grace, DefaultGrace))
		select {
		case <-p.Done():
		case <-t.C:
		case <-ctx.Done():
		}
		t.Stop()
	}
	stop(p)
	release(c)
}

// stop kills p's process group unless p already ended (its group may be
// gone and its number reused), then waits for it.
func stop(p *execx.Process) {
	select {
	case <-p.Done():
	default:
		p.Stop()
	}
	_ = p.Wait()
}

// stat is what Watch is now (nil: none, or unreadable).
func (s *Supervisor) stat() os.FileInfo {
	if s.Watch == "" {
		return nil
	}
	fi, err := os.Stat(s.Watch)
	if err != nil {
		return nil
	}
	return fi
}

// same reports whether a and b are the same file with the same size and
// modification time (nil is never the same).
func same(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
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
