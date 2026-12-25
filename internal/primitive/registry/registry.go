// Package registry provides a generic, duplicate-rejecting key-value registry
// with deterministic ordering and concurrency-safe read access.
package registry

import (
	"cmp"
	"errors"
	"fmt"
	"iter"
	"slices"
	"sync"
	"sync/atomic"
)

var (
	// ErrDuplicate is returned when registering a key that already exists.
	ErrDuplicate = errors.New("registry: duplicate key")
	// ErrNotFound is returned by Lookup when a key is not registered.
	ErrNotFound = errors.New("registry: key not found")
	// ErrFrozen is returned when Register is called on an immutable registry.
	ErrFrozen = errors.New("registry: frozen")
)

// Entry is one key-value pair passed to New or MustNew.
type Entry[K comparable, V any] struct {
	Key   K
	Value V
}

// Registry maps unique keys to values with deterministic insertion-order
// traversal and no silent overwrites. Registries built with New / MustNew are
// permanently frozen (lock-free concurrent reads); registries built with
// NewOpen accept incremental Register calls safely under a read-write mutex
// until Freeze is called.
type Registry[K comparable, V any] struct {
	mu     sync.RWMutex
	items  map[K]V
	order  []K
	frozen atomic.Bool
}

// New constructs a frozen Registry from entries, returning ErrDuplicate if any
// key appears more than once.
func New[K comparable, V any](entries ...Entry[K, V]) (*Registry[K, V], error) {
	items := make(map[K]V, len(entries))
	order := make([]K, 0, len(entries))
	for _, e := range entries {
		if _, dup := items[e.Key]; dup {
			return nil, fmt.Errorf("%w: %v", ErrDuplicate, e.Key)
		}
		items[e.Key] = e.Value
		order = append(order, e.Key)
	}
	r := &Registry[K, V]{items: items, order: order}
	r.frozen.Store(true)
	return r, nil
}

// MustNew constructs a frozen Registry from entries and panics on duplicate keys.
func MustNew[K comparable, V any](entries ...Entry[K, V]) *Registry[K, V] {
	r, err := New(entries...)
	if err != nil {
		panic(err)
	}
	return r
}

// NewOpen constructs an initially mutable Registry for incremental wiring.
func NewOpen[K comparable, V any]() *Registry[K, V] {
	return &Registry[K, V]{items: map[K]V{}}
}

// Register adds k -> v to an open Registry. It returns ErrFrozen if the
// registry has been frozen, or ErrDuplicate if k is already present.
func (r *Registry[K, V]) Register(k K, v V) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.frozen.Load() {
		return fmt.Errorf("%w: %v", ErrFrozen, k)
	}
	if _, dup := r.items[k]; dup {
		return fmt.Errorf("%w: %v", ErrDuplicate, k)
	}
	r.items[k] = v
	r.order = append(r.order, k)
	return nil
}

// MustRegister registers k -> v and panics on duplicate key or frozen registry.
func (r *Registry[K, V]) MustRegister(k K, v V) {
	if err := r.Register(k, v); err != nil {
		panic(err)
	}
}

// Freeze seals an open Registry against further Register calls.
func (r *Registry[K, V]) Freeze() {
	r.mu.Lock()
	r.frozen.Store(true)
	r.mu.Unlock()
}

// Get returns the value for k and whether it was found.
func (r *Registry[K, V]) Get(k K) (V, bool) {
	if r == nil {
		var zero V
		return zero, false
	}
	if r.frozen.Load() {
		v, ok := r.items[k]
		return v, ok
	}
	r.mu.RLock()
	v, ok := r.items[k]
	r.mu.RUnlock()
	return v, ok
}

// Lookup returns the value for k or ErrNotFound.
func (r *Registry[K, V]) Lookup(k K) (V, error) {
	v, ok := r.Get(k)
	if !ok {
		return v, fmt.Errorf("%w: %v", ErrNotFound, k)
	}
	return v, nil
}

// Has reports whether k is registered.
func (r *Registry[K, V]) Has(k K) bool {
	_, ok := r.Get(k)
	return ok
}

// Len returns the number of registered entries.
func (r *Registry[K, V]) Len() int {
	if r == nil {
		return 0
	}
	if r.frozen.Load() {
		return len(r.items)
	}
	r.mu.RLock()
	n := len(r.items)
	r.mu.RUnlock()
	return n
}

// Keys returns a fresh copy of all registered keys in insertion order.
func (r *Registry[K, V]) Keys() []K {
	if r == nil {
		return nil
	}
	if r.frozen.Load() {
		return slices.Clone(r.order)
	}
	r.mu.RLock()
	out := slices.Clone(r.order)
	r.mu.RUnlock()
	return out
}

// Values returns a fresh copy of all registered values in insertion order.
func (r *Registry[K, V]) Values() []V {
	if r == nil {
		return nil
	}
	if r.frozen.Load() {
		out := make([]V, 0, len(r.order))
		for _, k := range r.order {
			out = append(out, r.items[k])
		}
		return out
	}
	r.mu.RLock()
	out := make([]V, 0, len(r.order))
	for _, k := range r.order {
		out = append(out, r.items[k])
	}
	r.mu.RUnlock()
	return out
}

// All yields every registered key-value pair in insertion order from a
// point-in-time snapshot.
func (r *Registry[K, V]) All() iter.Seq2[K, V] {
	return func(yield func(K, V) bool) {
		if r == nil {
			return
		}
		if r.frozen.Load() {
			for _, k := range r.order {
				if !yield(k, r.items[k]) {
					return
				}
			}
			return
		}
		r.mu.RLock()
		snap := make([]Entry[K, V], 0, len(r.order))
		for _, k := range r.order {
			snap = append(snap, Entry[K, V]{Key: k, Value: r.items[k]})
		}
		r.mu.RUnlock()
		for _, e := range snap {
			if !yield(e.Key, e.Value) {
				return
			}
		}
	}
}

// SortedKeys returns all registered keys sorted in ascending order.
func SortedKeys[K cmp.Ordered, V any](r *Registry[K, V]) []K {
	keys := r.Keys()
	slices.Sort(keys)
	return keys
}

// SortedValues returns all registered values ordered by ascending key.
func SortedValues[K cmp.Ordered, V any](r *Registry[K, V]) []V {
	keys := SortedKeys(r)
	out := make([]V, 0, len(keys))
	for _, k := range keys {
		if v, ok := r.Get(k); ok {
			out = append(out, v)
		}
	}
	return out
}
