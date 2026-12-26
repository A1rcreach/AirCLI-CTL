// Package outbox implements a domain-agnostic transactional outbox relay
// primitive: state machine, single-source error classification (transient vs
// permanent), deterministic exponential backoff, lease fencing, bounded batch
// claiming without head-of-line blocking, and symmetric shutdown.
//
// It performs no wall-clock, random, filesystem, or network I/O on its own;
// callers inject Store, clock, and ID generation.
package outbox

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/registry"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
)

// State is the lifecycle state of an outbox record.
type State string

const (
	StatePending State = "pending"
	StateLeased  State = "leased"
	StateSent    State = "sent"
	StateDead    State = "dead"
)

// DefaultMaxAttempts is the default retry cap before a record transitions to dead.
const DefaultMaxAttempts = 10

// Record is one durable outbox entry written atomically alongside domain state.
type Record struct {
	ID            string
	Topic         string
	DedupeKey     string
	Payload       string
	State         State
	Attempts      int
	MaxAttempts   int
	NextAttemptAt int64
	LeaseToken    string
	LeaseUntil    int64
	LastError     string
	CreatedAt     int64
	UpdatedAt     int64
}

// NewRecord builds a ready-to-enqueue pending outbox record.
func NewRecord(id, topic, dedupeKey, payload string, now int64) Record {
	return Record{
		ID:            id,
		Topic:         topic,
		DedupeKey:     dedupeKey,
		Payload:       payload,
		State:         StatePending,
		Attempts:      0,
		MaxAttempts:   DefaultMaxAttempts,
		NextAttemptAt: now,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
}

// ErrorClass classifies a delivery error as transient (retryable) or permanent (dead-letter immediately).
type ErrorClass int

const (
	ErrorTransient ErrorClass = iota + 1
	ErrorPermanent
)

type permanentError struct{ err error }

func (e permanentError) Error() string { return e.err.Error() }
func (e permanentError) Unwrap() error { return e.err }

type transientError struct{ err error }

func (e transientError) Error() string { return e.err.Error() }
func (e transientError) Unwrap() error { return e.err }

// Permanent marks err as non-retryable so the relay dead-letters it immediately.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return permanentError{err: err}
}

// Transient marks err as retryable even if its underlying fault kind would
// otherwise be treated as permanent.
func Transient(err error) error {
	if err == nil {
		return nil
	}
	return transientError{err: err}
}

// ClassifyError is the single source of truth for transient vs permanent
// delivery failure classification.
func ClassifyError(err error) ErrorClass {
	if err == nil {
		return ErrorTransient
	}
	var te transientError
	if errors.As(err, &te) {
		return ErrorTransient
	}
	var pe permanentError
	if errors.As(err, &pe) {
		return ErrorPermanent
	}
	switch fault.KindOf(err) {
	case fault.Invalid, fault.Denied, fault.SafetyCheck, fault.Unsupported, fault.NotFound, fault.Conflict:
		return ErrorPermanent
	default:
		return ErrorTransient
	}
}

// Store is the persistence contract implemented by a plane's SQLite adapter.
type Store interface {
	ClaimDueOutbox(ctx context.Context, now int64, leaseToken string, leaseUntil int64, limit int) ([]Record, error)
	MarkOutboxSent(ctx context.Context, id, leaseToken string, now int64) error
	MarkOutboxRetry(ctx context.Context, id, leaseToken string, attempts int, nextAttemptAt int64, lastErr string, now int64) error
	MarkOutboxDead(ctx context.Context, id, leaseToken string, attempts int, lastErr string, now int64) error
	ResetLeasedOutbox(ctx context.Context, now int64) (int64, error)
}

// Handler delivers one outbox record for a registered topic. Handlers must be
// idempotent because delivery is at-least-once across crashes.
type Handler func(ctx context.Context, rec Record) error

// Config configures a Relay.
type Config struct {
	Store             Store
	Now               func() time.Time
	NewID             func() string
	Log               *slog.Logger
	PollInterval      time.Duration
	LeaseDuration     time.Duration
	BatchSize         int
	MaxBatchesPerPass int
	Backoff           resilience.BackoffConfig
}

// Relay claims due outbox records in bounded batches and dispatches them to
// registered topic handlers with lease fencing and exponential backoff.
type Relay struct {
	store             Store
	now               func() time.Time
	newID             func() string
	log               *slog.Logger
	pollInterval      time.Duration
	leaseDuration     time.Duration
	batchSize         int
	maxBatchesPerPass int
	backoff           resilience.BackoffConfig

	handlers *registry.Registry[string, Handler]

	wakeCh    chan struct{}
	jitterSeq atomic.Uint64
}

// NewRelay constructs a Relay with safe defaults.
func NewRelay(cfg Config) *Relay {
	poll := cfg.PollInterval
	if poll <= 0 {
		poll = 2 * time.Second
	}
	lease := cfg.LeaseDuration
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	batch := cfg.BatchSize
	if batch <= 0 {
		batch = 32
	}
	maxBatches := cfg.MaxBatchesPerPass
	if maxBatches <= 0 {
		maxBatches = 16
	}
	backoff := cfg.Backoff
	if backoff.Base == 0 && backoff.Max == 0 {
		backoff = resilience.BackoffConfig{
			Base:           1 * time.Second,
			Max:            5 * time.Minute,
			JitterFraction: 0.25,
		}
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	return &Relay{
		store:             cfg.Store,
		now:               cfg.Now,
		newID:             cfg.NewID,
		log:               log,
		pollInterval:      poll,
		leaseDuration:     lease,
		batchSize:         batch,
		maxBatchesPerPass: maxBatches,
		backoff:           backoff,
		handlers:          registry.NewOpen[string, Handler](),
		wakeCh:            make(chan struct{}, 1),
	}
}

// Register binds handler h to topic. Registering the same topic twice panics.
func (r *Relay) Register(topic string, h Handler) {
	if topic == "" || h == nil {
		panic("outbox: topic and handler must be non-empty")
	}
	r.handlers.MustRegister(topic, h)
}

// Wake nudges Run to poll immediately without blocking callers.
func (r *Relay) Wake() {
	select {
	case r.wakeCh <- struct{}{}:
	default:
	}
}

// Recover resets any records left in leased state by a prior crash so they are
// eligible for immediate redelivery on startup.
func (r *Relay) Recover(ctx context.Context) (int64, error) {
	if r.store == nil {
		return 0, nil
	}
	return r.store.ResetLeasedOutbox(ctx, r.now().Unix())
}

// ProcessOnce claims and processes up to MaxBatchesPerPass bounded batches of
// due records, returning the number of records attempted.
func (r *Relay) ProcessOnce(ctx context.Context) (int, error) {
	if r.store == nil {
		return 0, nil
	}
	processed := 0
	for range r.maxBatchesPerPass {
		if ctx.Err() != nil {
			return processed, ctx.Err()
		}
		now := r.now().Unix()
		leaseToken := r.newID()
		leaseSec := max(int64(1), int64(r.leaseDuration.Seconds()))
		leaseUntil := now + leaseSec

		batch, err := r.store.ClaimDueOutbox(ctx, now, leaseToken, leaseUntil, r.batchSize)
		if err != nil {
			return processed, err
		}
		if len(batch) == 0 {
			return processed, nil
		}
		for _, rec := range batch {
			if ctx.Err() != nil {
				return processed, ctx.Err()
			}
			processed++
			if err := r.dispatchOne(ctx, rec, leaseToken); err != nil {
				r.log.Warn("outbox: state transition failed", "id", rec.ID, "topic", rec.Topic, "err", err)
			}
		}
		if len(batch) < r.batchSize {
			return processed, nil
		}
	}
	return processed, nil
}

func (r *Relay) dispatchOne(ctx context.Context, rec Record, leaseToken string) error {
	h, ok := r.handlers.Get(rec.Topic)

	now := r.now().Unix()
	if !ok {
		return r.store.MarkOutboxDead(context.WithoutCancel(ctx), rec.ID, leaseToken, rec.Attempts+1, fmt.Sprintf("no handler registered for topic %q", rec.Topic), now)
	}
	err := h(ctx, rec)
	if err != nil && ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
		// Graceful shutdown ended the relay context (cancel or shutdown deadline):
		// preserve the leased state without burning a retry attempt or marking dead;
		// startup Recover() resets leased records back to pending immediately.
		// Note: if the handler hit its own internal timeout while ctx.Err() == nil,
		// this guard does not trigger and the failure counts as a normal retry.
		return nil
	}
	doneNow := r.now().Unix()
	if err == nil {
		return r.store.MarkOutboxSent(context.WithoutCancel(ctx), rec.ID, leaseToken, doneNow)
	}
	attempts := rec.Attempts + 1
	maxAttempts := rec.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxAttempts
	}
	if ClassifyError(err) == ErrorPermanent || attempts >= maxAttempts {
		return r.store.MarkOutboxDead(context.WithoutCancel(ctx), rec.ID, leaseToken, attempts, err.Error(), doneNow)
	}
	delay := r.nextDelay(attempts - 1)
	delaySec := int64(delay / time.Second)
	if delay > 0 && delaySec == 0 {
		delaySec = 1
	}
	return r.store.MarkOutboxRetry(context.WithoutCancel(ctx), rec.ID, leaseToken, attempts, doneNow+delaySec, err.Error(), doneNow)
}

func (r *Relay) nextDelay(retryIndex int) time.Duration {
	if r.backoff.Base <= 0 {
		return 0
	}
	// Deterministic low-discrepancy jitter sample in [0, 1).
	seq := r.jitterSeq.Add(1)
	sample := float64((seq*2654435761)%1000) / 1000.0
	return r.backoff.Delay(retryIndex, sample)
}

// Run recovers stale leases on start and drains due outbox records on wake
// signals and PollInterval ticks until ctx is cancelled.
func (r *Relay) Run(ctx context.Context) {
	if n, err := r.Recover(ctx); err != nil && ctx.Err() == nil {
		r.log.Warn("outbox: startup lease recovery failed", "err", err)
	} else if n > 0 {
		r.log.Info("outbox: recovered stale leased records", "count", n)
	}
	if _, err := r.ProcessOnce(ctx); err != nil && ctx.Err() == nil {
		r.log.Warn("outbox: initial pass failed", "err", err)
	}
	t := time.NewTimer(r.pollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.wakeCh:
			if _, err := r.ProcessOnce(ctx); err != nil && ctx.Err() == nil {
				r.log.Warn("outbox: pass failed", "err", err)
			}
		case <-t.C:
			if _, err := r.ProcessOnce(ctx); err != nil && ctx.Err() == nil {
				r.log.Warn("outbox: pass failed", "err", err)
			}
			t.Reset(r.pollInterval)
		}
	}
}
