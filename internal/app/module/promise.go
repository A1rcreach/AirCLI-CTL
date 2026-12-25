package module

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
)

// PromiseType is the journal type of the work a receipt promised: opened
// with the receipt's operation, committed once the work reported its
// outcome. One a crash left open is settled at recovery (Promises):
// unless its outcome was already reported, its owner reports it
// (Promised.Interrupted), exactly once however often the host agent starts.
// The receipt-first ops use it: the control service's restart
// (system.control.restart, system.control.rekey, its promotion).
const PromiseType = "receipt.after"

// AfterReceipt is the crash point after a receipt is out and before the
// work it promised runs (crash-test binaries only; the journal type is
// the receipt's op).
const AfterReceipt = "deferred"

// Promised is the owner of work receipts promise.
type Promised interface {
	// Outcomes are the event kinds reporting the work's outcome; their
	// data is the receipt's operation id.
	Outcomes(work json.RawMessage) []string
	// Interrupted reports work a crash stopped after its receipt. Returning a
	// non-nil error leaves the promise unsettled so recovery never silently
	// swallows persistence/read failures.
	Interrupted(ctx context.Context, work json.RawMessage, receipt string) error
}

// promise is the plan of a PromiseType operation.
type promise struct {
	Receipt string          `json:"receipt"`
	Owner   string          `json:"owner"`
	Work    json.RawMessage `json:"work"`
}

// Promise opens the PromiseType operation of the work receipt (an open
// operation of the caller's) promises; owner settles it after a crash.
func Promise(ctx context.Context, j journal.Scope[struct{}], receipt *journal.Op, owner, subject string, uid uint32, work any) (*journal.Op, error) {
	raw, err := json.Marshal(work)
	if err != nil {
		return nil, err
	}
	return j.Begin(ctx, PromiseType, subject, uid, promise{Receipt: receipt.ID(), Owner: owner, Work: raw}, nil)
}

// Keep is the Then of a receipt: the work, then the promise closes only
// when work durably persisted its outcome (returned nil). If work fails
// to persist its outcome or Commit fails, the promise stays open so crash
// recovery settles it.
func Keep(promised *journal.Op, op string, work func(ctx context.Context) error) func(ctx context.Context) {
	return func(ctx context.Context) {
		journal.Crashpoint(op, AfterReceipt)
		if err := work(ctx); err != nil {
			return
		}
		_ = promised.Commit(ctx)
	}
}

// Promises settles the promises a crash left open.
type Promises struct {
	Journal journal.Scope[struct{}]
	// Log reads the recorded events (outcomes reported before the crash).
	Log interface {
		Since(ctx context.Context, seq int64, limit int) ([]port.Event, error)
	}
	Owners map[string]Promised
}

// Recoverer is the journal's recoverer of PromiseType.
func (p Promises) Recoverer() journal.Recoverer { return journal.Recoverer{Settle: p.settle} }

// settle reports nothing when the receipt never committed (no reply
// promised anything) or the outcome was reported before the crash.
func (p Promises) settle(ctx context.Context, op port.Operation) error {
	var pr promise
	if err := jsonstrict.Decode([]byte(op.Plan), &pr); err != nil {
		return err
	}
	owner, ok := p.Owners[pr.Owner]
	if !ok {
		return fmt.Errorf("promise owner %q is not registered", pr.Owner)
	}
	receipt, err := p.Journal.Get(ctx, pr.Receipt)
	if err != nil || receipt.State != journal.Committed || p.reported(ctx, pr.Receipt, owner.Outcomes(pr.Work)) {
		return nil
	}
	return owner.Interrupted(ctx, pr.Work, pr.Receipt)
}

// reported tells whether an outcome event of receipt opID is recorded.
// Recovery runs before the host agent serves, so the control service has not yet
// fetched (and pruned) an event reported before the crash.
func (p Promises) reported(ctx context.Context, opID string, kinds []string) bool {
	var seq int64
	for {
		es, err := p.Log.Since(ctx, seq, 1000)
		if err != nil || len(es) == 0 {
			return false
		}
		for _, e := range es {
			if e.Data == opID && slices.Contains(kinds, e.Kind) {
				return true
			}
			seq = e.Seq
		}
	}
}
