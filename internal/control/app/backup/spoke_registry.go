package backup

import (
	"context"
	"sync"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
)

// workPayload is a compile-time closed sum type separating Spoke backup work
// from Spoke restore work so backup-only and restore-only fields can never be
// conflated on a single flat struct.
type workPayload interface {
	isWorkPayload()
	workKind() dn.WorkKind
}

type backupWork struct {
	snapshotID         string
	policy             dbackup.Policy
	target             dbackup.Target
	sourceSpecOverride string
	run                dbackup.Run
	objectKey          string
	manifestKey        string
	prevManifestSHA    string
	installationID     string
}

func (backupWork) isWorkPayload()          {}
func (backupWork) workKind() dn.WorkKind   { return dn.WorkBackupRun }

type restoreWork struct {
	snapshotID     string
	policy         dbackup.Policy
	target         dbackup.Target
	objectKey      string
	ciphertextSHA  string
	installationID string
	serviceName    string
	mounts         []string
	remaps         []dn.RestoreRemap
	createJSON     []byte
	relayToken     string // hub_relay restore staging token (≠ id)
}

func (restoreWork) isWorkPayload()          {}
func (restoreWork) workKind() dn.WorkKind   { return dn.WorkBackupRestore }

// workEntry is the typed runtime handle for one active Spoke work item.
type workEntry[T workPayload] struct {
	id         string // runID or restoreID
	nodeID     string
	dispatched bool
	granted    bool
	grantCount int
	startedAt  time.Time
	ctx        context.Context
	cancel     context.CancelFunc
	stopRenew  func()
	doneCh     chan error
	finishOnce sync.Once
	payload    T
}

func (e *workEntry[T]) workID() string          { return e.id }
func (e *workEntry[T]) workNodeID() string      { return e.nodeID }
func (e *workEntry[T]) workKind() dn.WorkKind   { return e.payload.workKind() }
func (e *workEntry[T]) workCtx() context.Context { return e.ctx }
func (e *workEntry[T]) isDispatched() bool      { return e.dispatched }
func (e *workEntry[T]) setDispatched(v bool)    { e.dispatched = v }
func (e *workEntry[T]) isGranted() bool         { return e.granted }
func (e *workEntry[T]) cancelWork() {
	if e.cancel != nil {
		e.cancel()
	}
}
func (e *workEntry[T]) markGrantedLocked() (int, bool) {
	e.grantCount++
	e.granted = true
	return e.grantCount, e.grantCount > 1
}

func (e *workEntry[T]) finish(err error) {
	e.finishOnce.Do(func() {
		if e.stopRenew != nil {
			e.stopRenew()
		}
		if e.doneCh != nil {
			e.doneCh <- err
			close(e.doneCh)
		}
	})
}

// spokeWork is the unexported handle stored in spokeRegistry so both backup
// and restore entries share one concurrency domain without losing static types.
type spokeWork interface {
	workID() string
	workNodeID() string
	workKind() dn.WorkKind
	workCtx() context.Context
	isDispatched() bool
	setDispatched(bool)
	isGranted() bool
	markGrantedLocked() (int, bool)
	cancelWork()
	finish(error)
}

// spokeRegistry owns active Spoke work entries and per-run cancel functions.
// Never acquired while holding schedulerState.mu or pendingKeyStore.mu.
type spokeRegistry struct {
	mu         sync.Mutex
	work       map[string]spokeWork
	runCancels map[string]context.CancelFunc
	// stopped is set by cancelAll (Module.Stop) and cleared by markRunning
	// (Module.Start). Guarded by mu.
	stopped bool
}

// markRunning reopens the registry for a new Module.Start lifecycle.
func (r *spokeRegistry) markRunning() {
	r.mu.Lock()
	r.stopped = false
	r.mu.Unlock()
}

// registerCancel records the cancel function of an inflight run. If the
// registry has been stopped (Module.Stop), the cancel is invoked immediately
// and never stored, so a run that passed beginInflight just before Stop can
// never escape cancellation and wedge waitInflight.
func (r *spokeRegistry) registerCancel(runID string, cancel context.CancelFunc) {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		return
	}
	if r.runCancels == nil {
		r.runCancels = map[string]context.CancelFunc{}
	}
	r.runCancels[runID] = cancel
	r.mu.Unlock()
}

func (r *spokeRegistry) deleteCancel(runID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.runCancels, runID)
}

func (r *spokeRegistry) cancelRun(runID string) {
	r.mu.Lock()
	cancel := r.runCancels[runID]
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// cancelAll marks the registry stopped and cancels every registered run.
// Later registerCancel calls cancel immediately until markRunning.
func (r *spokeRegistry) cancelAll() {
	r.mu.Lock()
	r.stopped = true
	cancels := make([]context.CancelFunc, 0, len(r.runCancels))
	for _, rc := range r.runCancels {
		cancels = append(cancels, rc)
	}
	r.runCancels = nil
	r.mu.Unlock()
	for _, rc := range cancels {
		rc()
	}
}

func (r *spokeRegistry) putWork(id string, e spokeWork) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.work == nil {
		r.work = map[string]spokeWork{}
	}
	r.work[id] = e
}

func (r *spokeRegistry) getWork(id string) (spokeWork, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.work[id]
	return e, ok
}

func (r *spokeRegistry) takeWork(id string) (spokeWork, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.work[id]
	if ok {
		delete(r.work, id)
	}
	return e, ok
}

func getTypedWork[T workPayload](r *spokeRegistry, id string) (*workEntry[T], bool) {
	w, ok := r.getWork(id)
	if !ok {
		return nil, false
	}
	typed, ok := w.(*workEntry[T])
	return typed, ok
}

func takeTypedWork[T workPayload](r *spokeRegistry, id string) (*workEntry[T], bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	w, ok := r.work[id]
	if !ok {
		return nil, false
	}
	typed, ok := w.(*workEntry[T])
	if !ok {
		return nil, false
	}
	delete(r.work, id)
	return typed, true
}

func (r *spokeRegistry) deleteWork(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.work, id)
}

func (r *spokeRegistry) resetDispatch(nodeID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.work {
		if e.workNodeID() == nodeID && !e.isGranted() {
			e.setDispatched(false)
		}
	}
}

func (r *spokeRegistry) markGranted(e spokeWork) (int, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return e.markGrantedLocked()
}
