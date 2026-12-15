package procsup

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestMain doubles as the child: PROCSUP_CHILD=sleep waits to be killed,
// =exit ends at once with status 3.
func TestMain(m *testing.M) {
	switch os.Getenv("PROCSUP_CHILD") {
	case "sleep":
		time.Sleep(time.Hour)
		os.Exit(0)
	case "exit":
		os.Exit(3)
	}
	os.Exit(m.Run())
}

type event struct {
	kind   string
	gen    uint64
	pid    int
	status string
	retry  time.Duration
}

// recorder is an Observer that sends every report on a channel.
type recorder struct{ c chan event }

func newRecorder() *recorder { return &recorder{c: make(chan event, 64)} }

func (r *recorder) Started(gen uint64, pid int) { r.c <- event{kind: "started", gen: gen, pid: pid} }
func (r *recorder) Exited(gen uint64, pid int, status string) {
	r.c <- event{kind: "exited", gen: gen, pid: pid, status: status}
}
func (r *recorder) Failed(gen uint64, err error, retry time.Duration) {
	r.c <- event{kind: "failed", gen: gen, status: err.Error(), retry: retry}
}

func (r *recorder) next(t *testing.T) event {
	t.Helper()
	select {
	case e := <-r.c:
		return e
	case <-time.After(10 * time.Second):
		t.Fatal("no report")
		return event{}
	}
}

func child(t *testing.T, mode string) func(gen uint64) (Child, error) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return func(gen uint64) (Child, error) {
		return Child{Argv: []string{self}, Env: []string{"PROCSUP_CHILD=" + mode}, Meta: gen}, nil
	}
}

// A ready generation is reported with its process and its Meta; when it
// dies the supervisor reports how and starts the next generation after
// the backoff; cancelling stops the running one by its process group and
// releases it.
func TestRestartsAChildThatEnded(t *testing.T) {
	rec := newRecorder()
	var mu sync.Mutex
	released := map[uint64]bool{}
	cmd := child(t, "sleep")
	probed := make(chan uint64, 8)
	s := &Supervisor{Observer: rec, MinBackoff: 20 * time.Millisecond,
		Command: func(gen uint64) (Child, error) {
			c, err := cmd(gen)
			c.Release = func() { mu.Lock(); released[gen] = true; mu.Unlock() }
			return c, err
		},
		Ready: func(_ context.Context, gen uint64, meta any) error {
			if meta.(uint64) != gen {
				t.Errorf("meta %v for generation %d", meta, gen)
			}
			probed <- gen
			return nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	e := rec.next(t)
	if e.kind != "started" || e.gen != 1 || e.pid == 0 || <-probed != 1 {
		t.Fatalf("first report %+v", e)
	}
	if gen, pid, meta, ok := s.Current(); !ok || gen != 1 || pid != e.pid || meta.(uint64) != 1 {
		t.Fatalf("current %d %d %v %v", gen, pid, meta, ok)
	}
	if err := syscall.Kill(e.pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if x := rec.next(t); x.kind != "exited" || x.gen != 1 || x.status != "signal: killed" {
		t.Fatalf("exit report %+v", x)
	}
	e2 := rec.next(t)
	if e2.kind != "started" || e2.gen != 2 || e2.pid == e.pid {
		t.Fatalf("second report %+v", e2)
	}
	if st := s.Status(); st.Phase != PhaseRunning || st.Restarts != 1 || st.LastExit != "signal: killed" {
		t.Fatalf("status %+v", st)
	}
	cancel()
	<-done
	if err := syscall.Kill(e2.pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("generation 2 still runs after the supervisor stopped: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !released[1] || !released[2] {
		t.Fatalf("released %v", released)
	}
	if st := s.Status(); st.Phase != PhaseStopped {
		t.Fatalf("status %+v", st)
	}
	if _, _, _, ok := s.Current(); ok {
		t.Fatal("a generation is current after the supervisor stopped")
	}
}

// A generation that cannot start or ends before it is ready is reported
// as failed; the waits double from MinBackoff up to MaxBackoff and the
// supervisor never gives up.
func TestFailuresBackOffWithoutGivingUp(t *testing.T) {
	rec := newRecorder()
	exit := child(t, "exit")
	s := &Supervisor{Observer: rec, MinBackoff: 10 * time.Millisecond, MaxBackoff: 40 * time.Millisecond,
		Command: func(gen uint64) (Child, error) {
			if gen%2 == 1 {
				return Child{}, errors.New("no command")
			}
			return exit(gen)
		},
		Ready: func(context.Context, uint64, any) error { return errors.New("not yet") }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	want := []time.Duration{10, 20, 40, 40, 40}
	for i, w := range want {
		e := rec.next(t)
		if e.kind != "failed" || e.gen != uint64(i+1) || e.retry != w*time.Millisecond {
			t.Fatalf("report %d: %+v", i, e)
		}
		if i == 1 && !strings.Contains(e.status, "ended before it was ready: exited 3") {
			t.Fatalf("report %d: %s", i, e.status)
		}
		if i == 0 && !strings.Contains(e.status, "no command") {
			t.Fatalf("report %d: %s", i, e.status)
		}
	}
	cancel()
	<-done
	if st := s.Status(); st.Phase != PhaseStopped || st.Restarts < 4 {
		t.Fatalf("status %+v", st)
	}
}
