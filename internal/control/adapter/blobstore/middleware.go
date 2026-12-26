// Package blobstore provides composable BlobStore middlewares (integrity,
// resilience, metrics) and the target-kind factory.
package blobstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"iter"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
)

// Chain applies middlewares around raw in order: the first middleware is
// innermost (closest to raw), the last is outermost.
func Chain(raw port.BlobStore, mw ...port.StoreMiddleware) port.BlobStore {
	s := raw
	for _, m := range mw {
		if m != nil {
			s = m(s)
		}
	}
	return s
}

// WithIntegrity computes SHA-256 and exact byte count on PutStream and
// verifies returned SHA-256 on GetStream EOF when present in ObjectMeta.
func WithIntegrity() port.StoreMiddleware {
	return func(next port.BlobStore) port.BlobStore {
		return &integrityStore{next: next}
	}
}

type integrityStore struct {
	next port.BlobStore
}

func (s *integrityStore) PutStream(ctx context.Context, key string, r io.Reader, opts port.PutOptions) (port.ObjectMeta, error) {
	h := sha256.New()
	cr := &hashCountReader{r: r, h: h}
	meta, err := s.next.PutStream(ctx, key, cr, opts)
	if err != nil {
		return port.ObjectMeta{}, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if meta.SHA256 != "" && meta.SHA256 != sum {
		return port.ObjectMeta{}, fmt.Errorf("%w: put digest mismatch", port.ErrBlobCorrupt)
	}
	meta.SHA256 = sum
	if meta.Size == 0 {
		meta.Size = cr.n
	}
	return meta, nil
}

func (s *integrityStore) GetStream(ctx context.Context, key string) (io.ReadCloser, port.ObjectMeta, error) {
	rc, meta, err := s.next.GetStream(ctx, key)
	if err != nil {
		return nil, port.ObjectMeta{}, err
	}
	if meta.SHA256 == "" {
		return rc, meta, nil
	}
	return &verifyReadCloser{rc: rc, expected: meta.SHA256, h: sha256.New()}, meta, nil
}

func (s *integrityStore) Head(ctx context.Context, key string) (port.ObjectMeta, bool, error) {
	return s.next.Head(ctx, key)
}
func (s *integrityStore) List(ctx context.Context, prefix string) iter.Seq2[port.ObjectMeta, error] {
	return s.next.List(ctx, prefix)
}
func (s *integrityStore) Delete(ctx context.Context, key string) error {
	return s.next.Delete(ctx, key)
}
func (s *integrityStore) ListIncompleteUploads(ctx context.Context, prefix string) ([]port.IncompleteUpload, error) {
	return s.next.ListIncompleteUploads(ctx, prefix)
}
func (s *integrityStore) AbortUpload(ctx context.Context, u port.IncompleteUpload) error {
	return s.next.AbortUpload(ctx, u)
}
func (s *integrityStore) Capabilities() port.BlobCapabilities {
	return s.next.Capabilities()
}
func (s *integrityStore) Probe(ctx context.Context) (port.ProbeReport, error) {
	return s.next.Probe(ctx)
}

type hashCountReader struct {
	r io.Reader
	h interface {
		io.Writer
		Sum([]byte) []byte
	}
	n int64
}

func (c *hashCountReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n += int64(n)
		_, _ = c.h.Write(p[:n])
	}
	return n, err
}

type verifyReadCloser struct {
	rc       io.ReadCloser
	expected string
	h        interface {
		io.Writer
		Sum([]byte) []byte
	}
}

func (v *verifyReadCloser) Read(p []byte) (int, error) {
	n, err := v.rc.Read(p)
	if n > 0 {
		_, _ = v.h.Write(p[:n])
	}
	if errors.Is(err, io.EOF) {
		got := hex.EncodeToString(v.h.Sum(nil))
		if got != v.expected {
			return n, fmt.Errorf("%w: got %s want %s", port.ErrBlobCorrupt, got, v.expected)
		}
	}
	return n, err
}

func (v *verifyReadCloser) Close() error { return v.rc.Close() }

// WithResilience guards operations with a per-target circuit breaker,
// rate limiter, and bounded retries for transient errors.
func WithResilience(targetID string, clk clock.Clock, breaker *resilience.KeyedBreaker[string], limiter *resilience.KeyedLimiter[string]) port.StoreMiddleware {
	return func(next port.BlobStore) port.BlobStore {
		return &resilienceStore{
			next:     next,
			targetID: targetID,
			clk:      clk,
			breaker:  breaker,
			limiter:  limiter,
		}
	}
}

type resilienceStore struct {
	next     port.BlobStore
	targetID string
	clk      clock.Clock
	breaker  *resilience.KeyedBreaker[string]
	limiter  *resilience.KeyedLimiter[string]
}

func (s *resilienceStore) guard(ctx context.Context, retryableOp bool, fn func() error) error {
	runOnce := func() error {
		now := s.clk.Now()
		if s.limiter != nil && !s.limiter.Allow(s.targetID, now) {
			return fmt.Errorf("%w: target rate limited", port.ErrBlobTransient)
		}
		var probe *resilience.BreakerProbe[string]
		if s.breaker != nil {
			var ok bool
			probe, ok = s.breaker.Allow(s.targetID, now)
			if !ok {
				return fmt.Errorf("%w: target circuit breaker open", port.ErrBlobTransient)
			}
			defer probe.Release()
		}
		err := fn()
		if probe != nil {
			if err == nil {
				probe.Success()
			} else if errors.Is(err, port.ErrBlobTransient) {
				probe.Failure(s.clk.Now())
			}
		}
		return err
	}
	if !retryableOp {
		return runOnce()
	}
	return resilience.Do(ctx, resilience.Policy{
		Attempts: 3,
		Base:     100 * time.Millisecond,
		Max:      2 * time.Second,
	}, func(err error) bool {
		return errors.Is(err, port.ErrBlobTransient)
	}, runOnce)
}

func (s *resilienceStore) PutStream(ctx context.Context, key string, r io.Reader, opts port.PutOptions) (port.ObjectMeta, error) {
	// Streams are not rewindable; guard with breaker/limiter without re-reading r.
	var meta port.ObjectMeta
	err := s.guard(ctx, false, func() error {
		var e error
		meta, e = s.next.PutStream(ctx, key, r, opts)
		return e
	})
	return meta, err
}

func (s *resilienceStore) GetStream(ctx context.Context, key string) (io.ReadCloser, port.ObjectMeta, error) {
	var rc io.ReadCloser
	var meta port.ObjectMeta
	err := s.guard(ctx, true, func() error {
		var e error
		rc, meta, e = s.next.GetStream(ctx, key)
		return e
	})
	return rc, meta, err
}

func (s *resilienceStore) Head(ctx context.Context, key string) (port.ObjectMeta, bool, error) {
	var meta port.ObjectMeta
	var found bool
	err := s.guard(ctx, true, func() error {
		var e error
		meta, found, e = s.next.Head(ctx, key)
		return e
	})
	return meta, found, err
}

func (s *resilienceStore) List(ctx context.Context, prefix string) iter.Seq2[port.ObjectMeta, error] {
	return s.next.List(ctx, prefix)
}

func (s *resilienceStore) Delete(ctx context.Context, key string) error {
	return s.guard(ctx, true, func() error {
		return s.next.Delete(ctx, key)
	})
}

func (s *resilienceStore) ListIncompleteUploads(ctx context.Context, prefix string) ([]port.IncompleteUpload, error) {
	var out []port.IncompleteUpload
	err := s.guard(ctx, true, func() error {
		var e error
		out, e = s.next.ListIncompleteUploads(ctx, prefix)
		return e
	})
	return out, err
}

func (s *resilienceStore) AbortUpload(ctx context.Context, u port.IncompleteUpload) error {
	return s.guard(ctx, true, func() error {
		return s.next.AbortUpload(ctx, u)
	})
}

func (s *resilienceStore) Capabilities() port.BlobCapabilities {
	return s.next.Capabilities()
}

func (s *resilienceStore) Probe(ctx context.Context) (port.ProbeReport, error) {
	return s.next.Probe(ctx)
}

// MetricsRecorder receives per-operation blobstore metrics.
type MetricsRecorder func(targetID, op string, bytes int64, dur time.Duration, err error)

// WithMetrics records bytes, latency, and error outcomes for each call.
func WithMetrics(targetID string, clk clock.Clock, rec MetricsRecorder) port.StoreMiddleware {
	return func(next port.BlobStore) port.BlobStore {
		if rec == nil {
			return next
		}
		return &metricsStore{next: next, targetID: targetID, clk: clk, rec: rec}
	}
}

type metricsStore struct {
	next     port.BlobStore
	targetID string
	clk      clock.Clock
	rec      MetricsRecorder
}

func (s *metricsStore) PutStream(ctx context.Context, key string, r io.Reader, opts port.PutOptions) (port.ObjectMeta, error) {
	start := s.clk.Now()
	meta, err := s.next.PutStream(ctx, key, r, opts)
	s.rec(s.targetID, "put", meta.Size, s.clk.Now().Sub(start), err)
	return meta, err
}
func (s *metricsStore) GetStream(ctx context.Context, key string) (io.ReadCloser, port.ObjectMeta, error) {
	start := s.clk.Now()
	rc, meta, err := s.next.GetStream(ctx, key)
	s.rec(s.targetID, "get", meta.Size, s.clk.Now().Sub(start), err)
	return rc, meta, err
}
func (s *metricsStore) Head(ctx context.Context, key string) (port.ObjectMeta, bool, error) {
	start := s.clk.Now()
	meta, found, err := s.next.Head(ctx, key)
	s.rec(s.targetID, "head", meta.Size, s.clk.Now().Sub(start), err)
	return meta, found, err
}
func (s *metricsStore) List(ctx context.Context, prefix string) iter.Seq2[port.ObjectMeta, error] {
	return s.next.List(ctx, prefix)
}
func (s *metricsStore) Delete(ctx context.Context, key string) error {
	start := s.clk.Now()
	err := s.next.Delete(ctx, key)
	s.rec(s.targetID, "delete", 0, s.clk.Now().Sub(start), err)
	return err
}
func (s *metricsStore) ListIncompleteUploads(ctx context.Context, prefix string) ([]port.IncompleteUpload, error) {
	return s.next.ListIncompleteUploads(ctx, prefix)
}
func (s *metricsStore) AbortUpload(ctx context.Context, u port.IncompleteUpload) error {
	return s.next.AbortUpload(ctx, u)
}
func (s *metricsStore) Capabilities() port.BlobCapabilities {
	return s.next.Capabilities()
}
func (s *metricsStore) Probe(ctx context.Context) (port.ProbeReport, error) {
	start := s.clk.Now()
	rep, err := s.next.Probe(ctx)
	s.rec(s.targetID, "probe", 0, s.clk.Now().Sub(start), err)
	return rep, err
}

// Opener constructs a raw BlobStore for one TargetKind.
type Opener func(ctx context.Context, target dbackup.Target, secret []byte) (port.BlobStore, error)

// Factory implements port.BlobStoreFactory by dispatching to registered
// openers and applying the standard Integrity -> Resilience -> Metrics chain.
type Factory struct {
	clk     clock.Clock
	openers map[dbackup.TargetKind]Opener
	breaker *resilience.KeyedBreaker[string]
	limiter *resilience.KeyedLimiter[string]
	metrics MetricsRecorder
}

var _ port.BlobStoreFactory = (*Factory)(nil)

// NewFactory creates a BlobStoreFactory with shared per-target resilience state.
func NewFactory(clk clock.Clock, openers map[dbackup.TargetKind]Opener, metrics MetricsRecorder) *Factory {
	return &Factory{
		clk:     clk,
		openers: openers,
		breaker: resilience.NewKeyedBreaker[string](resilience.BreakerConfig{
			FailureThreshold: 5,
			OpenDuration:     30 * time.Second,
			HalfOpenProbes:   1,
			MaxKeys:          256,
		}),
		limiter: resilience.NewKeyedLimiter[string](resilience.LimiterConfig{
			Rate:    50,
			Burst:   100,
			MaxKeys: 256,
		}),
		metrics: metrics,
	}
}

// Open constructs a wrapped BlobStore for target.
func (f *Factory) Open(ctx context.Context, target dbackup.Target, secret []byte) (port.BlobStore, error) {
	op, ok := f.openers[target.Kind]
	if !ok {
		return nil, fmt.Errorf("%w: unsupported target kind %q", port.ErrBlobPermanent, target.Kind)
	}
	raw, err := op(ctx, target, secret)
	if err != nil {
		return nil, err
	}
	return Chain(raw,
		WithIntegrity(),
		WithResilience(target.ID, f.clk, f.breaker, f.limiter),
		WithMetrics(target.ID, f.clk, f.metrics),
	), nil
}
