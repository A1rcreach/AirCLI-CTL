package node

import (
	"sync"
	"time"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/lease"
)

const workLeaseTTL = 30 * time.Minute

// WorkScope identifies the job and action bound to a WorkLease.
type WorkScope struct {
	JobID string
	Kind  dn.WorkKind
}

type workLeaseKey struct {
	Owner string
	JobID string
	Kind  dn.WorkKind
}

// WorkLeaseManager tracks active hub->node work leases backed by the unified
// generic lease.Store[WorkScope] state machine.
type WorkLeaseManager struct {
	mu    sync.Mutex
	store *lease.Store[WorkScope]
	byKey map[workLeaseKey]string
}

func newWorkLeaseManager() *WorkLeaseManager {
	return &WorkLeaseManager{
		store: lease.NewStore[WorkScope](),
		byKey: make(map[workLeaseKey]string),
	}
}

// IssueOrRefresh returns an active opaque WorkLease for (owner, jobID, kind).
// Repeated heartbeats before the spoke reports reuse and extend the same active
// lease ID so work dispatch stays idempotent.
func (w *WorkLeaseManager) IssueOrRefresh(owner, jobID string, kind dn.WorkKind, now time.Time, newID func() string) (lease.Lease[WorkScope], error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.purgeExpiredLocked(now)

	key := workLeaseKey{Owner: owner, JobID: jobID, Kind: kind}
	exp := now.Add(workLeaseTTL)
	scope := WorkScope{JobID: jobID, Kind: kind}
	if existingID, ok := w.byKey[key]; ok {
		if cur, exists := w.store.Get(existingID, now); exists && cur.State == lease.StateActive && cur.OwnerIdentity == owner {
			return w.store.UpsertActive(existingID, owner, exp, scope)
		}
		delete(w.byKey, key)
	}
	id := newID()
	l, err := w.store.IssueActive(id, owner, exp, scope)
	if err != nil {
		return lease.Lease[WorkScope]{}, err
	}
	w.byKey[key] = l.LeaseID
	return l, nil
}

// PurgeExpired removes expired leases from the store and prunes stale byKey index entries.
func (w *WorkLeaseManager) PurgeExpired(now time.Time) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.purgeExpiredLocked(now)
}

func (w *WorkLeaseManager) purgeExpiredLocked(now time.Time) int {
	n := w.store.PurgeExpired(now)
	for k, id := range w.byKey {
		if _, ok := w.store.Get(id, now); !ok {
			delete(w.byKey, k)
		}
	}
	return n
}

// VerifyOwner validates that leaseID exists, is Active at now, and belongs to callerNodeID.
func (w *WorkLeaseManager) VerifyOwner(leaseID, callerNodeID string, now time.Time) (lease.Lease[WorkScope], error) {
	return w.store.VerifyOwner(leaseID, callerNodeID, now)
}

// Revoke transitions leaseID to Revoked and clears its active index entry.
func (w *WorkLeaseManager) Revoke(leaseID string, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	l, ok := w.store.Get(leaseID, now)
	_, _ = w.store.Revoke(leaseID, now)
	if ok {
		key := workLeaseKey{Owner: l.OwnerIdentity, JobID: l.Scope.JobID, Kind: l.Scope.Kind}
		if w.byKey[key] == leaseID {
			delete(w.byKey, key)
		}
	}
}

func (m *Module) WorkLeases() *WorkLeaseManager {
	m.workLeaseOnce.Do(func() {
		m.workLeases = newWorkLeaseManager()
	})
	return m.workLeases
}

func (m *Module) nowTime() time.Time {
	if m.Env.Clock != nil {
		return m.Env.Clock.Now().UTC()
	}
	return time.Unix(m.now(), 0).UTC()
}

func (m *Module) newLeaseID() string {
	return m.Env.IDs.New()
}
