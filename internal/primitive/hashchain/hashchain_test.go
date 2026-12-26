package hashchain

import (
	"fmt"
	"testing"
)

func makeChain(n int) []Link {
	out := make([]Link, 0, n)
	prev := Genesis
	for i := 1; i <= n; i++ {
		h := Hash(prev, []byte(fmt.Sprintf("{\"seq\":%d}", i)))
		out = append(out, Link{Seq: int64(i), Prev: prev, Hash: h, Recomputed: h})
		prev = h
	}
	return out
}

func TestVerifierEmptyChain(t *testing.T) {
	var v Verifier
	if !v.OK() || v.Count() != 0 || v.LastSeq() != 0 || v.Head() != Genesis {
		t.Fatalf("zero verifier unexpected state: ok=%v count=%d last=%d head=%q", v.OK(), v.Count(), v.LastSeq(), v.Head())
	}
	bad, head, ok := v.Result()
	if bad != 0 || head != Genesis || !ok {
		t.Fatalf("empty Result() = (%d, %q, %v), want (0, Genesis, true)", bad, head, ok)
	}
}

func TestVerifierChunkedLargeChain(t *testing.T) {
	const total = 2505
	const chunk = 1000
	links := makeChain(total)
	v := NewVerifier()
	for i := 0; i < len(links); i += chunk {
		end := min(i+chunk, len(links))
		if !v.FeedAll(links[i:end]) {
			t.Fatalf("FeedAll failed at chunk [%d:%d], badSeq=%d", i, end, v.BadSeq())
		}
	}
	if !v.OK() || v.Count() != total || v.LastSeq() != total {
		t.Fatalf("unexpected state: ok=%v count=%d last=%d", v.OK(), v.Count(), v.LastSeq())
	}
	if v.Head() != links[len(links)-1].Hash {
		t.Fatalf("head mismatch: got %q want %q", v.Head(), links[len(links)-1].Hash)
	}
}

func TestVerifierDetectsTamperBreakAndGap(t *testing.T) {
	t.Run("tampered content", func(t *testing.T) {
		links := makeChain(5)
		links[2].Recomputed = Hash(links[2].Prev, []byte("{\"seq\":999}"))
		v := NewVerifier()
		if v.FeedAll(links) {
			t.Fatal("expected FeedAll to fail on tampered record")
		}
		bad, head, ok := v.Result()
		if bad != 3 || head != links[1].Hash || ok || v.Count() != 3 {
			t.Fatalf("got bad=%d head=%q count=%d, want 3, %q, 3", bad, head, v.Count(), links[1].Hash)
		}
		// Sticky failure: subsequent feeds must not advance state.
		if v.Feed(links[3]) || v.BadSeq() != 3 || v.Count() != 3 {
			t.Fatalf("verifier did not stay sticky after failure: bad=%d count=%d", v.BadSeq(), v.Count())
		}
	})

	t.Run("broken prev_hash", func(t *testing.T) {
		links := makeChain(4)
		links[3].Prev = Genesis
		bad, head, ok := Verify(links)
		if bad != 4 || head != links[2].Hash || ok {
			t.Fatalf("Verify = (%d, %q), want (4, %q)", bad, head, links[2].Hash)
		}
	})

	t.Run("seq gap across chunk boundary", func(t *testing.T) {
		links := makeChain(1002)
		links[1000].Seq = 1002 // skip 1001 right on chunk boundary
		v := NewVerifier()
		if !v.FeedAll(links[:1000]) {
			t.Fatal("first chunk should pass")
		}
		if v.FeedAll(links[1000:]) {
			t.Fatal("second chunk should fail on seq gap")
		}
		if v.BadSeq() != 1002 || v.Head() != links[999].Hash {
			t.Fatalf("got bad=%d head=%q", v.BadSeq(), v.Head())
		}
	})

	t.Run("first link seq != 1", func(t *testing.T) {
		links := makeChain(2)
		links[0].Seq = 2
		bad, head, ok := Verify(links)
		if bad != 2 || head != Genesis || ok {
			t.Fatalf("Verify = (%d, %q), want (2, Genesis)", bad, head)
		}
	})
}

func TestVerifierSeqZeroIsStickyFailure(t *testing.T) {
	links := makeChain(2)
	links[0].Seq = 0
	v := NewVerifier()
	if v.Feed(links[0]) {
		t.Fatal("seq 0 must fail verification")
	}
	if v.OK() {
		t.Fatal("OK() = true after malformed seq 0")
	}
	bad, head, ok := v.Result()
	if ok || bad != 0 || head != Genesis {
		t.Fatalf("Result() = (%d, %q, %v), want (0, Genesis, false)", bad, head, ok)
	}
	if v.Feed(links[1]) || v.OK() || v.Count() != 1 {
		t.Fatalf("failure was not sticky: ok=%v count=%d", v.OK(), v.Count())
	}
	_, _, ok = Verify([]Link{links[0]})
	if ok {
		t.Fatal("Verify must report a seq 0 link as broken")
	}
}
