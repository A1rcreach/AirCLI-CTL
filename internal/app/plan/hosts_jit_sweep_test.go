package plan

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func TestSweepExpiredJITRemovesPastDeadline(t *testing.T) {
	fs := hostfake.NewFiles("/etc/sudoers.d")
	acc := &hostfake.Accounts{FS: fs}
	h := &Hosts{Sudoers: acc}
	ctx := context.Background()

	alive := fmt.Sprintf("%s%d\nops ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, time.Now().Add(time.Hour).Unix())
	expired := fmt.Sprintf("%s%d\nops ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, time.Now().Add(-time.Minute).Unix())
	if err := acc.SeedSudoers("jit-alice", []byte(alive)); err != nil {
		t.Fatal(err)
	}
	if err := acc.SeedSudoers("jit-bob", []byte(expired)); err != nil {
		t.Fatal(err)
	}

	n, err := h.SweepExpiredJIT(ctx, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("removed=%d want 1", n)
	}
	if _, ok, err := acc.ReadSudoers("jit-alice"); err != nil || !ok {
		t.Fatalf("alive drop-in should remain: ok=%v err=%v", ok, err)
	}
	if _, ok, err := acc.ReadSudoers("jit-bob"); err != nil {
		t.Fatalf("read expired: %v", err)
	} else if ok {
		t.Fatal("expired drop-in should be removed")
	}
}

func TestParseJITSudoersExpiry(t *testing.T) {
	content := []byte(JITSudoersExpiryPrefix + "1700000120\nops ALL=(ALL) NOPASSWD:ALL\n")
	ts, ok := ParseJITSudoersExpiry(content)
	if !ok || ts != 1700000120 {
		t.Fatalf("got %d ok=%v", ts, ok)
	}
}

func TestParseSudoersOpTokenOrder(t *testing.T) {
	tok := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	cases := [][]byte{
		[]byte(SudoersOpPrefix + tok + "\n" + JITSudoersExpiryPrefix + "1700000120\nops ALL=(ALL) NOPASSWD:ALL\n"),
		[]byte(JITSudoersExpiryPrefix + "1700000120\n" + SudoersOpPrefix + tok + "\nops ALL=(ALL) NOPASSWD:ALL\n"),
	}
	for _, c := range cases {
		got, ok := ParseSudoersOpToken(c)
		if !ok || got != tok {
			t.Fatalf("token %q ok=%v in %q", got, ok, c)
		}
		exp, ok := ParseJITSudoersExpiry(c)
		if !ok || exp != 1700000120 {
			t.Fatalf("expiry %d ok=%v in %q", exp, ok, c)
		}
	}
	if _, ok := ParseSudoersOpToken([]byte(SudoersOpPrefix + "bad/token\n")); ok {
		t.Fatal("invalid token accepted")
	}
	if _, ok := ParseSudoersOpToken([]byte("ops ALL=(ALL) NOPASSWD:ALL\n")); ok {
		t.Fatal("missing token accepted")
	}
}
