package port

import (
	"context"
	"sync/atomic"
)

type requestKey struct{}

// Request is the request a handler runs for, carried by its context. A
// local request writes ctl.db in exactly one transaction, which also
// records that it committed and with which outcome (request_commits), so
// Settle can finish its audit after a crash. A request that sends a plan
// is settled by the plan: it must not have written before, and its own
// writes after that (pending change, finisher) are not marked.
type Request struct {
	ID      string
	wrote   atomic.Bool
	planned atomic.Bool
}

// Claim takes the request's one write transaction; false if it was taken.
func (r *Request) Claim() bool { return r.wrote.CompareAndSwap(false, true) }

// Plan makes the request a plan request; false if it already wrote.
func (r *Request) Plan() bool { r.planned.Store(true); return !r.wrote.Load() }

// Planned reports whether the request sends a plan.
func (r *Request) Planned() bool { return r.planned.Load() }

// WithRequest tags ctx with the request a local handler runs for.
func WithRequest(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestKey{}, &Request{ID: requestID})
}

// Detached is ctx without its request: writes under it are not the
// request's one transaction. gateway apply acts on the gateway program,
// not on ctl.db; what it records there (gateway_applied, gateway_placed,
// events) is the gateway's state, written as the placement loop writes
// it, and an interrupted apply settles as interrupted (run it again).
func Detached(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestKey{}, (*Request)(nil))
}

// RequestOf is the request ctx is tagged with (nil = none).
func RequestOf(ctx context.Context) *Request {
	r, _ := ctx.Value(requestKey{}).(*Request)
	return r
}

// Outcome is what a write callback returns to commit its transaction and
// still fail the request with Err: the request's final error is recorded
// in the same transaction (request_commits), e.g. a failed login that
// counts the failure.
type Outcome struct{ Err error }

func (o *Outcome) Error() string { return o.Err.Error() }
func (o *Outcome) Unwrap() error { return o.Err }

// CommitWith commits the transaction and fails the request with err.
func CommitWith(err error) error { return &Outcome{Err: err} }
