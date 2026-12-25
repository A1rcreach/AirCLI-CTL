// Package journal is the operation state machine that makes every write
// use case recoverable after a crash:
//
//	planned → prepared → applied → committed
//	   └──────────┴──────────┴──→ rolled_back
//
// Undo steps are persisted before the side effect they revert; recovery at
// daemon start either commits (when a Recoverer verifies the live state
// already matches the target) or replays undo in reverse.
package journal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// State is an operation's lifecycle state.
type State = string

// States.
const (
	Planned        State = "planned"
	Prepared       State = "prepared"
	Applied        State = "applied"
	Committed      State = "committed"
	RolledBack     State = "rolled_back"
	RollbackFailed State = "rollback_failed"
)

// next is the lifecycle as a transition table; every state change goes
// through it, so an illegal transition (commit after rollback, prepare
// after apply, …) is a programming error caught at the transition.
var next = map[State][]State{
	Planned:        {Prepared, Applied, Committed, RolledBack, RollbackFailed},
	Prepared:       {Applied, Committed, RolledBack, RollbackFailed},
	Applied:        {Committed, RolledBack, RollbackFailed},
	RollbackFailed: {RolledBack, RollbackFailed},
}

func (o *Op) to(s State) error {
	for _, n := range next[o.rec.State] {
		if n == s {
			o.rec.State = s
			return nil
		}
	}
	return fmt.Errorf("journal: operation %s: illegal transition %s → %s", o.rec.ID, o.rec.State, s)
}

// Step is one persisted undo action: a compensator kind and its opaque
// payload. The journal knows no domain: modules register the compensator
// for each kind they record (see Compensate).
type Step struct {
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// NewStep builds a step of kind with payload p (a plain JSON value).
func NewStep[P any](kind string, p P) Step {
	b, err := json.Marshal(p)
	if err != nil {
		panic(fmt.Sprintf("journal: step %s payload: %v", kind, err))
	}
	return Step{Kind: kind, Payload: b}
}

// Compensator reverts one step. Compensators must be idempotent:
// re-running after a crash during recovery converges to the same state.
type Compensator func(ctx context.Context, payload json.RawMessage) error

// Compensate registers the typed compensator for kind (at wiring time).
// Registering a kind twice is a wiring bug and panics.
func Compensate[P any](j *Journal, kind string, fn func(ctx context.Context, p P) error) {
	if _, dup := j.compensators[kind]; dup {
		panic("journal: compensator registered twice: " + kind)
	}
	j.compensators[kind] = func(ctx context.Context, raw json.RawMessage) error {
		var p P
		if err := jsonstrict.Decode(raw, &p); err != nil {
			return fmt.Errorf("decode %s payload: %w", kind, err)
		}
		return fn(ctx, p)
	}
}

// Change is a database change deferred to an operation's commit. It is
// made by a Scope (so it sees only that module's repositories) and runs
// in the journal's transaction, atomically with the state change. An
// operation may commit changes from several scopes (secret rotation
// commits the secret's new version and each service's redelivery).
type Change struct{ apply func(port.Tx) error }

// Recoverer decides at recovery whether an unfinished operation already
// reached its target (then commit runs in the same transaction as the
// state change). A nil Verify means "always roll back".
type Recoverer struct {
	Verify func(ctx context.Context, op port.Operation) (done bool, commit Change, err error)
	// Settle reports an operation of this type a crash left open, once
	// every other unfinished operation is decided (it may look at their
	// outcome) and before this one is rolled back: a crash between the
	// two settles it again, so Settle must notice its own earlier report.
	Settle func(ctx context.Context, op port.Operation) error
}

// Scope is a module's view of the journal: Begin's check and the changes
// it makes see only the repositories R the module owns. The composition
// root builds one per module; modules never see the whole transaction.
type Scope[R any] struct {
	j    *Journal
	view func(port.Tx) R
}

// NewScope views j through view (composition root only).
func NewScope[R any](j *Journal, view func(port.Tx) R) Scope[R] { return Scope[R]{j, view} }

// Begin records a planned operation; check runs in the same transaction
// (to reserve objects or reject conflicts atomically).
func (s Scope[R]) Begin(ctx context.Context, typ, subject string, uid uint32, plan any, check func(R) error) (*Op, error) {
	var c func(port.Tx) error
	if check != nil {
		c = func(tx port.Tx) error { return check(s.view(tx)) }
	}
	return s.j.begin(ctx, typ, subject, uid, plan, c)
}

// BeginKeyed is Begin under a plan's idempotency key: when the key
// already started an operation, it records nothing and returns that
// operation as prior (op is nil).
func (s Scope[R]) BeginKeyed(ctx context.Context, key, typ, subject string, uid uint32, plan any, check func(R) error) (op *Op, prior *port.Operation, err error) {
	var c func(port.Tx) error
	if check != nil {
		c = func(tx port.Tx) error { return check(s.view(tx)) }
	}
	return s.j.beginKeyed(ctx, key, typ, subject, uid, plan, c)
}

// Change defers fn to an operation's commit.
func (s Scope[R]) Change(fn func(R) error) Change {
	return Change{func(tx port.Tx) error { return fn(s.view(tx)) }}
}

// Commit finishes op with fn (and any further changes) in one transaction.
func (s Scope[R]) Commit(ctx context.Context, op *Op, fn func(R) error, more ...Change) error {
	return op.Commit(ctx, append([]Change{s.Change(fn)}, more...)...)
}

// Journal drives operations.
type Journal struct {
	store        port.Store
	files        spi.Files
	backupRoot   string // layout.OperationBackups
	clock        clock.Clock
	ids          ids.IDs
	recoverers   map[string]Recoverer
	compensators map[string]Compensator
	finalizers   map[string]Compensator
}

// New builds a journal over store, keeping backups under backupRoot. It
// registers the file compensators it owns itself (see files.go).
func New(store port.Store, files spi.Files, backupRoot string, clock clock.Clock, ids ids.IDs) *Journal {
	j := &Journal{store: store, files: files, backupRoot: backupRoot, clock: clock, ids: ids,
		recoverers: map[string]Recoverer{}, compensators: map[string]Compensator{}, finalizers: map[string]Compensator{}}
	j.registerFiles()
	return j
}

// Recoverer registers the recoverer of operation type typ. Every journaled
// operation type needs one; Begin refuses types without.
func (j *Journal) Recoverer(typ string, r Recoverer) {
	if _, dup := j.recoverers[typ]; dup {
		panic("journal: recoverer registered twice: " + typ)
	}
	j.recoverers[typ] = r
}

// Op is one running operation.
type Op struct {
	j    *Journal
	rec  port.Operation
	undo []Step
	seq  int
}

// ID returns the operation id.
func (o *Op) ID() string { return o.rec.ID }

// Record returns the persisted operation.
func (o *Op) Record() port.Operation { return o.rec }

func (j *Journal) begin(ctx context.Context, typ, subject string, uid uint32, plan any, check func(port.Tx) error) (*Op, error) {
	o, _, err := j.beginKeyed(ctx, "", typ, subject, uid, plan, check)
	return o, err
}

// beginKeyed records a planned operation under an idempotency key. When
// the key already started an operation, nothing is recorded and that
// operation is returned instead (the caller answers with its outcome and
// does not run anything). The lookup and the insert share one
// transaction, and the key is unique in the table, so two plans under one
// key never both run.
func (j *Journal) beginKeyed(ctx context.Context, key, typ, subject string, uid uint32, plan any, check func(port.Tx) error) (*Op, *port.Operation, error) {
	if _, ok := j.recoverers[typ]; !ok {
		return nil, nil, fmt.Errorf("operation type %s has no recoverer", typ)
	}
	pb, err := json.Marshal(plan)
	if err != nil {
		return nil, nil, err
	}
	now := j.clock.Now().Unix()
	var prior *port.Operation
	o := &Op{j: j, rec: port.Operation{ID: j.ids.New(), Key: key, Type: typ, Subject: subject, State: Planned, Plan: string(pb), Undo: "[]", PrincipalUID: uid, CreatedAt: now, UpdatedAt: now}}
	err = j.store.Write(ctx, func(tx port.Tx) error {
		if key != "" {
			got, found, err := tx.OpByKey(key)
			if err != nil {
				return err
			}
			if found {
				prior = &got
				return nil
			}
		}
		if check != nil {
			if err := check(tx); err != nil {
				return err
			}
		}
		return tx.InsertOp(o.rec)
	})
	if err != nil || prior != nil {
		return nil, prior, err
	}
	crashpoint(typ, Planned)
	return o, nil, nil
}

// Get returns the operation id.
func (s Scope[R]) Get(ctx context.Context, id string) (port.Operation, error) {
	var op port.Operation
	err := s.j.store.Read(ctx, func(tx port.Tx) error {
		var err error
		op, err = tx.GetOp(id)
		return err
	})
	return op, err
}

// ByKey returns the operation an idempotency key started.
func (s Scope[R]) ByKey(ctx context.Context, key string) (port.Operation, error) {
	return s.j.ByKey(ctx, key)
}

// ByKey returns the operation an idempotency key started.
func (j *Journal) ByKey(ctx context.Context, key string) (port.Operation, error) {
	var op port.Operation
	err := j.store.Read(ctx, func(tx port.Tx) error {
		var found bool
		var err error
		op, found, err = tx.OpByKey(key)
		if err != nil {
			return err
		}
		if !found {
			return fault.NotFound
		}
		return nil
	})
	return op, err
}

// BackupDir returns (creating) <operation backups>/<op id>.
func (o *Op) BackupDir() (string, error) {
	dir := path.Join(o.j.backupRoot, o.rec.ID)
	if err := o.j.files.EnsureDir(o.j.backupRoot, 0o700, 0, 0); err != nil {
		return "", err
	}
	if err := o.j.files.EnsureDir(dir, 0o700, 0, 0); err != nil {
		return "", err
	}
	return dir, nil
}

func (o *Op) save(ctx context.Context, changes ...Change) error {
	ub, _ := json.Marshal(o.undo)
	o.rec.Undo = string(ub)
	o.rec.UpdatedAt = o.j.clock.Now().Unix()
	return o.j.store.Write(ctx, func(tx port.Tx) error {
		if err := tx.UpdateOp(o.rec); err != nil {
			return err
		}
		for _, c := range changes {
			if c.apply == nil {
				continue
			}
			if err := c.apply(tx); err != nil {
				return err
			}
		}
		return nil
	})
}

// Undo persists undo steps; call it BEFORE performing the matching effect.
func (o *Op) Undo(ctx context.Context, steps ...Step) error {
	o.undo = append(o.undo, steps...)
	return o.save(ctx)
}

func (o *Op) advance(ctx context.Context, s State, changes ...Change) error {
	prev := o.rec.State
	if err := o.to(s); err != nil {
		return err
	}
	if err := o.save(ctx, changes...); err != nil {
		o.rec.State = prev
		return err
	}
	return nil
}

func (o *Op) pruneBackups() {
	if o.j.backupRoot != "" && o.j.files != nil {
		_ = o.j.files.RemoveTree(path.Join(o.j.backupRoot, o.rec.ID))
	}
}

// Prepared marks that all undo material is in place.
func (o *Op) Prepared(ctx context.Context) error {
	if err := o.advance(ctx, Prepared); err != nil {
		return err
	}
	crashpoint(o.rec.Type, Prepared)
	return nil
}

// Applied marks that side effects were executed.
func (o *Op) Applied(ctx context.Context) error {
	if err := o.advance(ctx, Applied); err != nil {
		return err
	}
	crashpoint(o.rec.Type, Applied)
	return nil
}

// Finalize registers a best-effort cleanup for kind, run after the
// operation that recorded the step has committed. It is not an undo:
// rollback never calls it. Registering a kind twice panics.
func Finalize[P any](j *Journal, kind string, fn func(ctx context.Context, p P) error) {
	if _, dup := j.finalizers[kind]; dup {
		panic("journal: finalizer registered twice: " + kind)
	}
	j.finalizers[kind] = func(ctx context.Context, raw json.RawMessage) error {
		var p P
		if err := jsonstrict.Decode(raw, &p); err != nil {
			return fmt.Errorf("decode %s payload: %w", kind, err)
		}
		return fn(ctx, p)
	}
}

// Commit finishes the operation; the changes commit atomically with the
// state change. Finalizers run afterwards and cannot fail the commit.
func (o *Op) Commit(ctx context.Context, changes ...Change) error {
	if err := o.advance(ctx, Committed, changes...); err != nil {
		return err
	}
	o.pruneBackups()
	o.runFinalizers(ctx)
	return nil
}

// Finish advances the operation sequentially through any remaining
// non-terminal states (Planned → Prepared → Applied → Committed). If any
// transition fails, Finish returns immediately without evaluating later
// transitions (in particular, Commit is never attempted after Prepared or
// Applied fails).
func (o *Op) Finish(ctx context.Context, changes ...Change) error {
	switch State(o.rec.State) {
	case Planned:
		if err := o.Prepared(ctx); err != nil {
			return err
		}
		if err := o.Applied(ctx); err != nil {
			return err
		}
		return o.Commit(ctx, changes...)
	case Prepared:
		if err := o.Applied(ctx); err != nil {
			return err
		}
		return o.Commit(ctx, changes...)
	case Applied:
		return o.Commit(ctx, changes...)
	default:
		return fmt.Errorf("journal: cannot finish operation %s from state %s", o.rec.ID, o.rec.State)
	}
}

func (o *Op) runFinalizers(ctx context.Context) {
	for _, step := range o.undo {
		if f, ok := o.j.finalizers[step.Kind]; ok {
			_ = f(ctx, step.Payload)
		}
	}
}

// UnfinishedUndo returns the undo steps of every operation that is not
// committed or rolled back. A decode failure is returned to the caller.
func (j *Journal) UnfinishedUndo(ctx context.Context) ([]Step, error) {
	var ops []port.Operation
	if err := j.store.Read(ctx, func(tx port.Tx) error {
		var err error
		ops, err = tx.UnfinishedOps()
		return err
	}); err != nil {
		return nil, err
	}
	var out []Step
	for _, rec := range ops {
		var steps []Step
		if err := jsonstrict.Decode([]byte(rec.Undo), &steps); err != nil {
			return nil, fmt.Errorf("journal: operation %s undo: %w", rec.ID, err)
		}
		out = append(out, steps...)
	}
	return out, nil
}

// Abort replays undo in reverse and records rolled_back. It returns cause
// (joined with any undo failure).
func (o *Op) Abort(ctx context.Context, cause error) error {
	uerr, serr := o.rollback(ctx, cause)
	return errors.Join(cause, uerr, serr)
}

func (o *Op) rollback(ctx context.Context, cause error) (undoErr, saveErr error) {
	undoErr = o.j.replay(ctx, o.undo)
	target := RolledBack
	if undoErr != nil {
		target = RollbackFailed
	}
	prevState, prevErr := o.rec.State, o.rec.Error
	if err := o.to(target); err != nil {
		return undoErr, err
	}
	msg := ""
	if cause != nil {
		msg = cause.Error()
	}
	if undoErr != nil {
		msg += " | undo: " + undoErr.Error()
	}
	o.rec.Error = msg
	saveErr = o.save(context.WithoutCancel(ctx))
	if saveErr != nil {
		o.rec.State, o.rec.Error = prevState, prevErr
		return undoErr, saveErr
	}
	if undoErr == nil {
		o.pruneBackups()
	}
	return undoErr, nil
}

func (j *Journal) replay(ctx context.Context, steps []Step) error {
	var errs []error
	for i := len(steps) - 1; i >= 0; i-- {
		c, ok := j.compensators[steps[i].Kind]
		if !ok {
			errs = append(errs, fmt.Errorf("%s: no compensator registered", steps[i].Kind))
			continue
		}
		if err := c(ctx, steps[i].Payload); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", steps[i].Kind, err))
		}
	}
	return errors.Join(errs...)
}

// Counts counts operations by outcome (system.health).
func (j *Journal) Counts(ctx context.Context) (port.OpCounts, error) {
	var c port.OpCounts
	err := j.store.Read(ctx, func(tx port.Tx) error {
		var err error
		c, err = tx.CountOps()
		return err
	})
	return c, err
}

// RecoveryReport summarizes one recovery run.
type RecoveryReport struct {
	Committed  []string
	RolledBack []string
	Failed     []string
}

// recoverCause preserves the original error cause when retrying a
// rollback_failed operation so recovery does not overwrite diagnostic context.
func recoverCause(rec port.Operation) error {
	if rec.State == string(RollbackFailed) && rec.Error != "" {
		base, _, _ := strings.Cut(rec.Error, " | undo: ")
		if base != "" {
			return errors.New(base)
		}
		return errors.New(rec.Error)
	}
	return errors.New("recovered after crash")
}

// Recover resolves every unfinished operation.
func (j *Journal) Recover(ctx context.Context) (RecoveryReport, error) {
	var rep RecoveryReport
	var ops []port.Operation
	if err := j.store.Read(ctx, func(tx port.Tx) error {
		var err error
		ops, err = tx.UnfinishedOps()
		return err
	}); err != nil {
		return rep, err
	}
	var settle []port.Operation
	for _, rec := range ops {
		if j.recoverers[rec.Type].Settle != nil {
			settle = append(settle, rec)
			continue
		}
		o := &Op{j: j, rec: rec}
		if err := jsonstrict.Decode([]byte(rec.Undo), &o.undo); err != nil {
			rep.Failed = append(rep.Failed, rec.ID)
			continue
		}
		r := j.recoverers[rec.Type]
		if r.Verify != nil && rec.State != string(Planned) && rec.State != string(RollbackFailed) {
			done, commit, err := r.Verify(ctx, rec)
			if err != nil {
				rep.Failed = append(rep.Failed, rec.ID)
				continue
			}
			if done {
				if err := o.Commit(ctx, commit); err != nil {
					rep.Failed = append(rep.Failed, rec.ID)
				} else {
					rep.Committed = append(rep.Committed, rec.ID)
				}
				continue
			}
		}
		if uerr, serr := o.rollback(ctx, recoverCause(rec)); uerr != nil || serr != nil {
			rep.Failed = append(rep.Failed, rec.ID)
			continue
		}
		rep.RolledBack = append(rep.RolledBack, rec.ID)
	}
	for _, rec := range settle {
		if err := j.recoverers[rec.Type].Settle(ctx, rec); err != nil {
			rep.Failed = append(rep.Failed, rec.ID)
			continue
		}
		o := &Op{j: j, rec: rec}
		if err := jsonstrict.Decode([]byte(rec.Undo), &o.undo); err != nil {
			rep.Failed = append(rep.Failed, rec.ID)
			continue
		}
		if uerr, serr := o.rollback(ctx, recoverCause(rec)); uerr != nil || serr != nil {
			rep.Failed = append(rep.Failed, rec.ID)
			continue
		}
		rep.RolledBack = append(rep.RolledBack, rec.ID)
	}
	return rep, nil
}

// SaveBackup stores data under the backup directory and returns its path.
func (o *Op) SaveBackup(name string, data []byte) (string, error) {
	dir, err := o.BackupDir()
	if err != nil {
		return "", err
	}
	o.seq++
	b := path.Join(dir, fmt.Sprintf("%02d-%s", o.seq, name))
	return b, o.j.files.CreateExcl(b, data, 0o600, 0, 0)
}
