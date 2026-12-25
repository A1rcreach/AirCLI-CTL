// Package lease provides a generic, concurrency-safe lease state machine:
// Pending -> Active -> Revoking -> Revoked | Expired.
// It is a pure L0 primitive (all timestamps are passed explicitly by callers).
package lease

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// State is the lifecycle state of a Lease.
type State string

const (
	StatePending  State = "pending"
	StateActive   State = "active"
	StateRevoking State = "revoking"
	StateRevoked  State = "revoked"
	StateExpired  State = "expired"
)

var (
	ErrInvalidLease      = errors.New("lease: invalid lease parameters")
	ErrAlreadyExists     = errors.New("lease: already exists")
	ErrNotFound          = errors.New("lease: not found")
	ErrOwnerMismatch     = errors.New("lease: owner identity mismatch")
	ErrExpired           = errors.New("lease: expired")
	ErrInvalidTransition = errors.New("lease: invalid state transition")
)

// Lease binds a typed Scope to a single OwnerIdentity with a monotonic lifecycle.
type Lease[T any] struct {
	LeaseID       string
	OwnerIdentity string
	ExpiresAt     time.Time
	State         State
	Scope         T
}

// IsTerminal reports whether the lease has reached a terminal state.
func (l Lease[T]) IsTerminal() bool {
	return l.State == StateRevoked || l.State == StateExpired
}

// IsExpired reports whether l has passed ExpiresAt at now.
// A zero ExpiresAt represents a lease without wall-clock expiry.
func (l Lease[T]) IsExpired(now time.Time) bool {
	return !l.ExpiresAt.IsZero() && !now.Before(l.ExpiresAt)
}

// EffectiveState returns the state of l at now, promoting non-terminal expired
// leases to StateExpired.
func (l Lease[T]) EffectiveState(now time.Time) State {
	if !l.IsTerminal() && l.IsExpired(now) {
		return StateExpired
	}
	return l.State
}

// CanTransition reports whether moving from l.State to to is valid.
func (l Lease[T]) CanTransition(to State) bool {
	switch l.State {
	case StatePending:
		return to == StateActive || to == StateRevoking || to == StateRevoked || to == StateExpired
	case StateActive:
		return to == StateRevoking || to == StateRevoked || to == StateExpired
	case StateRevoking:
		return to == StateRevoked || to == StateExpired
	default:
		return false
	}
}

// VerifyOwner checks that caller owns l and l is Active at now.
func (l Lease[T]) VerifyOwner(caller string, now time.Time) error {
	if caller == "" || caller != l.OwnerIdentity {
		return fmt.Errorf("%w: caller %q does not own lease %q", ErrOwnerMismatch, caller, l.LeaseID)
	}
	eff := l.EffectiveState(now)
	if eff == StateExpired {
		return fmt.Errorf("%w: lease %q", ErrExpired, l.LeaseID)
	}
	if eff != StateActive {
		return fmt.Errorf("%w: lease %q is %s", ErrInvalidTransition, l.LeaseID, eff)
	}
	return nil
}

// Store is a concurrency-safe in-memory registry of typed Leases.
type Store[T any] struct {
	mu     sync.RWMutex
	leases map[string]Lease[T]
}

// NewStore creates an empty Store.
func NewStore[T any]() *Store[T] {
	return &Store[T]{leases: make(map[string]Lease[T])}
}

// Issue registers a new lease (defaulting empty State to StatePending).
func (s *Store[T]) Issue(l Lease[T]) (Lease[T], error) {
	if l.LeaseID == "" || l.OwnerIdentity == "" {
		return Lease[T]{}, ErrInvalidLease
	}
	if l.State == "" {
		l.State = StatePending
	}
	switch l.State {
	case StatePending, StateActive:
	default:
		return Lease[T]{}, fmt.Errorf("%w: initial state %s", ErrInvalidTransition, l.State)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.leases[l.LeaseID]; exists {
		return Lease[T]{}, fmt.Errorf("%w: %s", ErrAlreadyExists, l.LeaseID)
	}
	s.leases[l.LeaseID] = l
	return l, nil
}

// IssueActive registers a new lease directly in StateActive.
func (s *Store[T]) IssueActive(id, owner string, expiresAt time.Time, scope T) (Lease[T], error) {
	return s.Issue(Lease[T]{
		LeaseID:       id,
		OwnerIdentity: owner,
		ExpiresAt:     expiresAt,
		State:         StateActive,
		Scope:         scope,
	})
}

// UpsertActive registers an active lease or refreshes an existing non-terminal
// lease belonging to the same owner. If id already belongs to a different owner,
// ErrOwnerMismatch is returned.
func (s *Store[T]) UpsertActive(id, owner string, expiresAt time.Time, scope T) (Lease[T], error) {
	if id == "" || owner == "" {
		return Lease[T]{}, ErrInvalidLease
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.leases[id]; ok {
		if cur.OwnerIdentity != owner {
			return Lease[T]{}, fmt.Errorf("%w: lease %q owned by %q, not %q", ErrOwnerMismatch, id, cur.OwnerIdentity, owner)
		}
		if cur.IsTerminal() {
			return Lease[T]{}, fmt.Errorf("%w: lease %q is terminal (%s)", ErrInvalidTransition, id, cur.State)
		}
		cur.ExpiresAt = expiresAt
		cur.State = StateActive
		cur.Scope = scope
		s.leases[id] = cur
		return cur, nil
	}
	l := Lease[T]{
		LeaseID:       id,
		OwnerIdentity: owner,
		ExpiresAt:     expiresAt,
		State:         StateActive,
		Scope:         scope,
	}
	s.leases[id] = l
	return l, nil
}

// Get looks up a lease by ID and returns its effective state at now.
func (s *Store[T]) Get(id string, now time.Time) (Lease[T], bool) {
	s.mu.RLock()
	l, ok := s.leases[id]
	s.mu.RUnlock()
	if !ok {
		return Lease[T]{}, false
	}
	l.State = l.EffectiveState(now)
	return l, true
}

// Transition moves lease id to state to at time now.
func (s *Store[T]) Transition(id string, to State, now time.Time) (Lease[T], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.leases[id]
	if !ok {
		return Lease[T]{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if !l.IsTerminal() && l.IsExpired(now) {
		l.State = StateExpired
		s.leases[id] = l
		if to == StateExpired {
			return l, nil
		}
		return Lease[T]{}, fmt.Errorf("%w: %s", ErrExpired, id)
	}
	if !l.CanTransition(to) {
		return Lease[T]{}, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, l.State, to)
	}
	l.State = to
	s.leases[id] = l
	return l, nil
}

// Activate moves a Pending lease to Active.
func (s *Store[T]) Activate(id string, now time.Time) (Lease[T], error) {
	return s.Transition(id, StateActive, now)
}

// BeginRevoke moves a Pending or Active lease to Revoking.
func (s *Store[T]) BeginRevoke(id string, now time.Time) (Lease[T], error) {
	return s.Transition(id, StateRevoking, now)
}

// Revoke moves a non-terminal lease to Revoked.
func (s *Store[T]) Revoke(id string, now time.Time) (Lease[T], error) {
	return s.Transition(id, StateRevoked, now)
}

// VerifyOwner verifies that lease id exists, is Active at now, and is owned by caller.
func (s *Store[T]) VerifyOwner(id, caller string, now time.Time) (Lease[T], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.leases[id]
	if !ok {
		return Lease[T]{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if !l.IsTerminal() && l.IsExpired(now) {
		l.State = StateExpired
		s.leases[id] = l
	}
	if err := l.VerifyOwner(caller, now); err != nil {
		return Lease[T]{}, err
	}
	return l, nil
}

// Consume atomically verifies ownership of an Active lease and transitions it to Revoked.
func (s *Store[T]) Consume(id, caller string, now time.Time) (Lease[T], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.leases[id]
	if !ok {
		return Lease[T]{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if !l.IsTerminal() && l.IsExpired(now) {
		l.State = StateExpired
		s.leases[id] = l
	}
	if err := l.VerifyOwner(caller, now); err != nil {
		return Lease[T]{}, err
	}
	l.State = StateRevoked
	s.leases[id] = l
	return l, nil
}

// PurgeExpired removes leases that are expired or terminal at now and returns
// the number of removed entries.
func (s *Store[T]) PurgeExpired(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	for id, l := range s.leases {
		eff := l.EffectiveState(now)
		if eff == StateExpired || eff == StateRevoked {
			delete(s.leases, id)
			removed++
		}
	}
	return removed
}

// List returns a snapshot of all leases with their effective state at now.
func (s *Store[T]) List(now time.Time) []Lease[T] {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Lease[T], 0, len(s.leases))
	for _, l := range s.leases {
		l.State = l.EffectiveState(now)
		out = append(out, l)
	}
	return out
}

// Load inserts or replaces a lease record as-is (for hydrating from durable storage).
func (s *Store[T]) Load(l Lease[T]) error {
	if l.LeaseID == "" || l.OwnerIdentity == "" {
		return ErrInvalidLease
	}
	if l.State == "" {
		l.State = StatePending
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.leases[l.LeaseID] = l
	return nil
}

// Delete removes a lease from the in-memory store (e.g., when durable Pending
// registration failed before any external side effect occurred).
func (s *Store[T]) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.leases, id)
}

// ForceTransition moves lease id to state to according to CanTransition without
// rejecting due to wall-clock expiry. Use this during revocation/reconciliation
// when an expired lease still requires external cleanup before reaching a
// terminal state.
func (s *Store[T]) ForceTransition(id string, to State) (Lease[T], error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.leases[id]
	if !ok {
		return Lease[T]{}, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	if l.State == to {
		return l, nil
	}
	if !l.CanTransition(to) {
		return Lease[T]{}, fmt.Errorf("%w: %s -> %s", ErrInvalidTransition, l.State, to)
	}
	l.State = to
	s.leases[id] = l
	return l, nil
}

// ByOwner returns a snapshot of all leases owned by owner with their effective
// state at now.
func (s *Store[T]) ByOwner(owner string, now time.Time) []Lease[T] {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Lease[T]
	for _, l := range s.leases {
		if l.OwnerIdentity != owner {
			continue
		}
		l.State = l.EffectiveState(now)
		out = append(out, l)
	}
	return out
}

// PendingRevokes returns all leases currently in StateRevoking (raw state,
// regardless of expiry) that still require external cleanup.
func (s *Store[T]) PendingRevokes() []Lease[T] {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Lease[T]
	for _, l := range s.leases {
		if l.State == StateRevoking {
			out = append(out, l)
		}
	}
	return out
}
