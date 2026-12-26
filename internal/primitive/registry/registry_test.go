package registry_test

import (
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/registry"
)

func TestNewRejectsDuplicate(t *testing.T) {
	_, err := registry.New(
		registry.Entry[string, int]{Key: "a", Value: 1},
		registry.Entry[string, int]{Key: "b", Value: 2},
		registry.Entry[string, int]{Key: "a", Value: 3},
	)
	if !errors.Is(err, registry.ErrDuplicate) {
		t.Fatalf("New duplicate error = %v, want ErrDuplicate", err)
	}
}

func TestFrozenRegistryOperations(t *testing.T) {
	r := registry.MustNew(
		registry.Entry[string, int]{Key: "c", Value: 3},
		registry.Entry[string, int]{Key: "a", Value: 1},
		registry.Entry[string, int]{Key: "b", Value: 2},
	)
	if err := r.Register("d", 4); !errors.Is(err, registry.ErrFrozen) {
		t.Fatalf("Register on frozen = %v, want ErrFrozen", err)
	}
	if v, ok := r.Get("b"); !ok || v != 2 {
		t.Fatalf("Get(b) = (%v, %v), want (2, true)", v, ok)
	}
	if _, ok := r.Get("missing"); ok {
		t.Fatal("Get(missing) = true, want false")
	}
	if _, err := r.Lookup("missing"); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("Lookup(missing) = %v, want ErrNotFound", err)
	}
	if !slices.Equal(r.Keys(), []string{"c", "a", "b"}) {
		t.Fatalf("Keys() = %v, want [c a b]", r.Keys())
	}
	if !slices.Equal(registry.SortedKeys(r), []string{"a", "b", "c"}) {
		t.Fatalf("SortedKeys() = %v, want [a b c]", registry.SortedKeys(r))
	}
	if !slices.Equal(registry.SortedValues(r), []int{1, 2, 3}) {
		t.Fatalf("SortedValues() = %v, want [1 2 3]", registry.SortedValues(r))
	}
	// Mutating returned Keys slice must not corrupt registry.
	keys := r.Keys()
	keys[0] = "mutated"
	if r.Keys()[0] != "c" {
		t.Fatal("mutating returned Keys slice corrupted internal state")
	}
	var iterKeys []string
	for k := range r.All() {
		iterKeys = append(iterKeys, k)
	}
	if !slices.Equal(iterKeys, []string{"c", "a", "b"}) {
		t.Fatalf("All() keys = %v, want [c a b]", iterKeys)
	}
}

func TestOpenRegistryConcurrencyAndFreeze(t *testing.T) {
	r := registry.NewOpen[int, string]()
	if err := r.Register(2, "two"); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(2, "dup"); !errors.Is(err, registry.ErrDuplicate) {
		t.Fatalf("duplicate Register = %v, want ErrDuplicate", err)
	}
	if err := r.Register(1, "one"); err != nil {
		t.Fatal(err)
	}
	r.Freeze()
	if err := r.Register(3, "three"); !errors.Is(err, registry.ErrFrozen) {
		t.Fatalf("Register after Freeze = %v, want ErrFrozen", err)
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if v, ok := r.Get(1); !ok || v != "one" {
					t.Errorf("Get(1) = (%q, %v)", v, ok)
				}
				if r.Len() != 2 {
					t.Errorf("Len() = %d", r.Len())
				}
				_ = registry.SortedKeys(r)
			}
		}()
	}
	wg.Wait()
}

func TestOpenRegistryConcurrentRegisterGetAndFreeze(t *testing.T) {
	r := registry.NewOpen[int, int]()
	var wg sync.WaitGroup
	// Concurrent readers while writers and Freeze run.
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				_, _ = r.Get(i % 64)
				_ = r.Len()
				_ = r.Keys()
				_ = r.Values()
				for range r.All() {
				}
			}
		}()
	}
	// Concurrent writers.
	for w := range 4 {
		wg.Add(1)
		go func(base int) {
			defer wg.Done()
			for i := range 16 {
				_ = r.Register(base*16+i, i)
			}
		}(w)
	}
	// Concurrent Freeze.
	wg.Add(1)
	go func() {
		defer wg.Done()
		r.Freeze()
	}()
	wg.Wait()
	if err := r.Register(9999, 1); !errors.Is(err, registry.ErrFrozen) {
		t.Fatalf("Register after concurrent Freeze = %v, want ErrFrozen", err)
	}
}
