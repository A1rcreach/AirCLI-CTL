package plan

import (
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func zeroed(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return len(b) > 0
}

// The keys Keygen stages for ACME orders are bounded and one-shot: a
// handle is taken once; a key expires after StagedKeyTTL; at most
// StagedKeyMax wait (the oldest is evicted); a newer Keygen for the same
// name replaces the older; a handle for another name is refused and spent;
// a restarted daemon (a new SiteCerts) knows no handle. Every dropped key
// is zeroed.
func TestStagedKeys(t *testing.T) {
	clk := &hostfake.Clock{}
	clk.Set(time.Unix(1_800_000_000, 0))
	s := &SiteCerts{Clock: clk, IDs: &hostfake.IDs{}}
	gen := func(name string) (string, []byte) {
		t.Helper()
		k, err := s.Keygen(name, []string{name + ".example.org"})
		if err != nil || k.Handle == "" || len(k.Fingerprint) != 64 {
			t.Fatalf("keygen %s: %+v %v", name, k, err)
		}
		return k.Handle, s.staged[k.Handle].der
	}
	code := func(err error) fault.Kind { return fault.KindOf(err) }

	// handle reuse
	h, _ := gen("a")
	if _, err := s.take("a", h); err != nil {
		t.Fatal(err)
	}
	if _, err := s.take("a", h); code(err) != fault.NotFound {
		t.Fatalf("a handle used twice: %v", err)
	}
	// expiry
	h, der := gen("b")
	clk.Advance(StagedKeyTTL - time.Second)
	if len(s.staged) != 1 {
		t.Fatal("expired early")
	}
	clk.Advance(time.Second)
	if _, err := s.take("b", h); code(err) != fault.NotFound || !zeroed(der) || len(s.staged) != 0 {
		t.Fatalf("an expired key: %v zeroed=%v left=%d", err, zeroed(der), len(s.staged))
	}
	// the count bound evicts the oldest
	first, firstDER := gen("n0")
	var last string
	for i := 1; i <= StagedKeyMax; i++ {
		clk.Advance(time.Second)
		last, _ = gen("n" + string(rune('a'+i)))
	}
	if len(s.staged) != StagedKeyMax || !zeroed(firstDER) {
		t.Fatalf("staged %d, oldest zeroed %v", len(s.staged), zeroed(firstDER))
	}
	if _, err := s.take("n0", first); code(err) != fault.NotFound {
		t.Fatalf("the evicted key: %v", err)
	}
	if _, err := s.take("n"+string(rune('a'+StagedKeyMax)), last); err != nil {
		t.Fatalf("the newest key: %v", err)
	}
	// a newer order for a name replaces the older key
	old, oldDER := gen("c")
	if _, _ = gen("c"); !zeroed(oldDER) {
		t.Fatal("the replaced key was not zeroed")
	}
	if _, err := s.take("c", old); code(err) != fault.NotFound {
		t.Fatalf("the replaced key: %v", err)
	}
	// another name's handle is refused and spent
	h, der = gen("d")
	if _, err := s.take("e", h); code(err) != fault.Invalid || !zeroed(der) {
		t.Fatalf("a handle of another name: %v", err)
	}
	if _, err := s.take("d", h); code(err) != fault.NotFound {
		t.Fatalf("the refused handle still works: %v", err)
	}
	// a restart forgets everything
	h, _ = gen("f")
	restarted := &SiteCerts{Clock: clk, IDs: &hostfake.IDs{}}
	if _, err := restarted.take("f", h); code(err) != fault.NotFound {
		t.Fatalf("a handle after a restart: %v", err)
	}
}
