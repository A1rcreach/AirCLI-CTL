package outbox

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
)

type memStore struct {
	mu      sync.Mutex
	records map[string]*Record
	order   []string
}

func newMemStore() *memStore {
	return &memStore{records: map[string]*Record{}}
}

func (s *memStore) enqueue(rec Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, existing := range s.records {
		if existing.DedupeKey == rec.DedupeKey {
			return
		}
	}
	cp := rec
	s.records[rec.ID] = &cp
	s.order = append(s.order, rec.ID)
}

func (s *memStore) get(id string) Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.records[id]
}

func (s *memStore) ClaimDueOutbox(_ context.Context, now int64, leaseToken string, leaseUntil int64, limit int) ([]Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var due []*Record
	for _, id := range s.order {
		r := s.records[id]
		if (r.State == StatePending && r.NextAttemptAt <= now) || (r.State == StateLeased && r.LeaseUntil <= now) {
			due = append(due, r)
		}
	}
	slices.SortFunc(due, func(a, b *Record) int {
		if a.NextAttemptAt != b.NextAttemptAt {
			if a.NextAttemptAt < b.NextAttemptAt {
				return -1
			}
			return 1
		}
		if a.CreatedAt != b.CreatedAt {
			if a.CreatedAt < b.CreatedAt {
				return -1
			}
			return 1
		}
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	if len(due) > limit {
		due = due[:limit]
	}
	out := make([]Record, 0, len(due))
	for _, r := range due {
		r.State = StateLeased
		r.LeaseToken = leaseToken
		r.LeaseUntil = leaseUntil
		r.UpdatedAt = now
		out = append(out, *r)
	}
	return out, nil
}

func (s *memStore) MarkOutboxSent(_ context.Context, id, leaseToken string, now int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[id]
	if r != nil && r.LeaseToken == leaseToken {
		r.State = StateSent
		r.LeaseToken = ""
		r.LeaseUntil = 0
		r.UpdatedAt = now
	}
	return nil
}

func (s *memStore) MarkOutboxRetry(_ context.Context, id, leaseToken string, attempts int, nextAttemptAt int64, lastErr string, now int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[id]
	if r != nil && r.LeaseToken == leaseToken {
		r.State = StatePending
		r.Attempts = attempts
		r.NextAttemptAt = nextAttemptAt
		r.LastError = lastErr
		r.LeaseToken = ""
		r.LeaseUntil = 0
		r.UpdatedAt = now
	}
	return nil
}

func (s *memStore) MarkOutboxDead(_ context.Context, id, leaseToken string, attempts int, lastErr string, now int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.records[id]
	if r != nil && r.LeaseToken == leaseToken {
		r.State = StateDead
		r.Attempts = attempts
		r.LastError = lastErr
		r.LeaseToken = ""
		r.LeaseUntil = 0
		r.UpdatedAt = now
	}
	return nil
}

func (s *memStore) ResetLeasedOutbox(_ context.Context, now int64) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int64
	for _, r := range s.records {
		if r.State == StateLeased {
			r.State = StatePending
			r.LeaseToken = ""
			r.LeaseUntil = 0
			r.NextAttemptAt = now
			r.UpdatedAt = now
			n++
		}
	}
	return n, nil
}

func TestRelayFailurePaths(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("crash recovery resets leased records and delivers on restart", func(t *testing.T) {
		t.Parallel()
		st := newMemStore()
		now := time.Unix(1000, 0)
		rec := NewRecord("r1", "test.topic", "k1", "payload", now.Unix())
		rec.State = StateLeased
		rec.LeaseToken = "crashed-worker"
		rec.LeaseUntil = now.Unix() + 120
		st.enqueue(rec)

		var seq atomic.Int64
		relay := NewRelay(Config{
			Store: st,
			Now:   func() time.Time { return now },
			NewID: func() string { return fmt.Sprintf("id-%d", seq.Add(1)) },
		})
		delivered := 0
		relay.Register("test.topic", func(_ context.Context, _ Record) error {
			delivered++
			return nil
		})

		recovered, err := relay.Recover(ctx)
		if err != nil || recovered != 1 {
			t.Fatalf("Recover = (%d, %v), want (1, nil)", recovered, err)
		}
		n, err := relay.ProcessOnce(ctx)
		if err != nil || n != 1 || delivered != 1 {
			t.Fatalf("ProcessOnce = (%d, %v) delivered=%d", n, err, delivered)
		}
		if got := st.get("r1").State; got != StateSent {
			t.Fatalf("expected sent, got %s", got)
		}
	})

	t.Run("permanent vs transient classification and backoff without head-of-line blocking", func(t *testing.T) {
		t.Parallel()
		st := newMemStore()
		now := time.Unix(2000, 0)
		rFailTransient := NewRecord("r-trans", "test.topic", "k-trans", "trans", now.Unix())
		rFailTransient.MaxAttempts = 3
		rFailPerm := NewRecord("r-perm", "test.topic", "k-perm", "perm", now.Unix())
		rGood := NewRecord("r-good", "test.topic", "k-good", "good", now.Unix())
		st.enqueue(rFailTransient)
		st.enqueue(rFailPerm)
		st.enqueue(rGood)

		var seq atomic.Int64
		relay := NewRelay(Config{
			Store:             st,
			Now:               func() time.Time { return now },
			NewID:             func() string { return fmt.Sprintf("id-%d", seq.Add(1)) },
			BatchSize:         1, // force single-item batches to prove failed head does not block tail
			MaxBatchesPerPass: 10,
			Backoff:           resilience.BackoffConfig{Base: 10 * time.Second, Max: 60 * time.Second},
		})
		var goodDelivered bool
		relay.Register("test.topic", func(_ context.Context, rec Record) error {
			switch rec.ID {
			case "r-trans":
				return errors.New("temporary network blip")
			case "r-perm":
				return fault.New(fault.Invalid, "malformed payload")
			case "r-good":
				goodDelivered = true
				return nil
			}
			return nil
		})

		if _, err := relay.ProcessOnce(ctx); err != nil {
			t.Fatalf("ProcessOnce: %v", err)
		}
		if !goodDelivered || st.get("r-good").State != StateSent {
			t.Fatalf("good record was blocked by failing records: delivered=%v state=%s", goodDelivered, st.get("r-good").State)
		}
		if st.get("r-perm").State != StateDead || st.get("r-perm").Attempts != 1 {
			t.Fatalf("permanent error should dead-letter immediately: %+v", st.get("r-perm"))
		}
		tr := st.get("r-trans")
		if tr.State != StatePending || tr.Attempts != 1 || tr.NextAttemptAt <= now.Unix() {
			t.Fatalf("transient error should schedule future backoff: %+v", tr)
		}

		// Advance clock past backoff until max_attempts exhausted -> dead
		now = time.Unix(tr.NextAttemptAt+1, 0)
		if _, err := relay.ProcessOnce(ctx); err != nil {
			t.Fatal(err)
		}
		tr = st.get("r-trans")
		now = time.Unix(tr.NextAttemptAt+1, 0)
		if _, err := relay.ProcessOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if got := st.get("r-trans"); got.State != StateDead || got.Attempts != 3 {
			t.Fatalf("expected dead after 3 attempts, got %+v", got)
		}
	})

	t.Run("graceful shutdown cancel on last attempt preserves lease without marking dead", func(t *testing.T) {
		t.Parallel()
		st := newMemStore()
		now := time.Unix(2500, 0)
		rec := NewRecord("r-cancel", "test.topic", "k-cancel", "payload", now.Unix())
		rec.MaxAttempts = 3
		rec.Attempts = 2 // last attempt before max_attempts
		st.enqueue(rec)

		var seq atomic.Int64
		relay := NewRelay(Config{
			Store: st,
			Now:   func() time.Time { return now },
			NewID: func() string { return fmt.Sprintf("id-%d", seq.Add(1)) },
		})

		runCtx, cancel := context.WithCancel(ctx)
		var mode atomic.Int32
		relay.Register("test.topic", func(hctx context.Context, _ Record) error {
			if mode.Load() == 0 {
				cancel()
				return hctx.Err()
			}
			return nil
		})

		if _, err := relay.ProcessOnce(runCtx); err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("ProcessOnce during cancel: %v", err)
		}
		got := st.get("r-cancel")
		if got.State != StateLeased {
			t.Fatalf("expected record to remain leased after graceful cancel, got %s (attempts=%d)", got.State, got.Attempts)
		}
		if got.Attempts != 2 {
			t.Fatalf("expected attempts to remain 2 after graceful cancel, got %d", got.Attempts)
		}

		// Startup recovery resets leased -> pending, and next attempt delivers successfully.
		recovered, err := relay.Recover(ctx)
		if err != nil || recovered != 1 {
			t.Fatalf("Recover = (%d, %v), want (1, nil)", recovered, err)
		}
		if got := st.get("r-cancel"); got.State != StatePending || got.Attempts != 2 {
			t.Fatalf("expected pending with attempts=2 after Recover, got %+v", got)
		}

		mode.Store(1)
		n, err := relay.ProcessOnce(ctx)
		if err != nil || n != 1 {
			t.Fatalf("ProcessOnce after recovery = (%d, %v), want (1, nil)", n, err)
		}
		if got := st.get("r-cancel"); got.State != StateSent {
			t.Fatalf("expected sent after recovery delivery, got %+v", got)
		}
	})

	t.Run("symmetric shutdown on context cancel", func(t *testing.T) {
		t.Parallel()
		st := newMemStore()
		var seq atomic.Int64
		relay := NewRelay(Config{
			Store:        st,
			Now:          func() time.Time { return time.Unix(3000, 0) },
			NewID:        func() string { return fmt.Sprintf("id-%d", seq.Add(1)) },
			PollInterval: time.Hour,
		})
		runCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			relay.Run(runCtx)
		}()
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Relay.Run did not exit promptly after context cancel")
		}
	})

	t.Run("shutdown deadline preserves attempt while handler timeout still retries", func(t *testing.T) {
		t.Parallel()
		st := newMemStore()
		var seq atomic.Int64
		relay := NewRelay(Config{
			Store: st,
			Now:   func() time.Time { return time.Unix(4000, 0) },
			NewID: func() string { return fmt.Sprintf("id-%d", seq.Add(1)) },
		})

		// Case 1: relay ctx expires with DeadlineExceeded -> preserve leased state, no retry burned.
		relay.Register("deadline-shutdown", func(hctx context.Context, _ Record) error {
			<-hctx.Done()
			return hctx.Err()
		})
		rec1 := NewRecord("r-dl-shut", "deadline-shutdown", "k-dl-shut", "{}", 4000)
		rec1.Attempts = 1
		rec1.MaxAttempts = 3
		st.enqueue(rec1)
		dlCtx, cancel := context.WithDeadline(ctx, time.Now().Add(5*time.Millisecond))
		defer cancel()
		if _, err := relay.ProcessOnce(dlCtx); err != nil {
			t.Fatalf("ProcessOnce with deadline ctx: %v", err)
		}
		if got := st.get("r-dl-shut"); got.State != StateLeased || got.Attempts != 1 {
			t.Fatalf("shutdown deadline should preserve leased/attempts=1, got %+v", got)
		}

		// Case 2: relay ctx is alive, handler itself returns context.DeadlineExceeded -> retry IS burned.
		relay.Register("handler-timeout", func(_ context.Context, _ Record) error {
			return context.DeadlineExceeded
		})
		rec2 := NewRecord("r-h-to", "handler-timeout", "k-h-to", "{}", 4000)
		rec2.Attempts = 1
		rec2.MaxAttempts = 3
		st.enqueue(rec2)
		if _, err := relay.ProcessOnce(ctx); err != nil {
			t.Fatalf("ProcessOnce with handler timeout: %v", err)
		}
		if got := st.get("r-h-to"); got.State != StatePending || got.Attempts != 2 {
			t.Fatalf("handler timeout should increment attempts to 2, got %+v", got)
		}
	})
}
