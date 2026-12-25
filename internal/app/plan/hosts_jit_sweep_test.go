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

func TestParseSudoersOpTokenSkipsInvalidLine(t *testing.T) {
	tok := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	got, ok := ParseSudoersOpToken([]byte(SudoersOpPrefix + "not-a-token\n" + SudoersOpPrefix + tok + "\nops ALL=(ALL) NOPASSWD:ALL\n"))
	if !ok || got != tok {
		t.Fatalf("later valid token not found: %q ok=%v", got, ok)
	}
	if _, ok := ParseSudoersOpToken([]byte(SudoersOpPrefix + "bad\n" + SudoersOpPrefix + "ALSO-BAD\n")); ok {
		t.Fatal("invalid tokens accepted")
	}
	upper := "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
	if _, ok := ParseSudoersOpToken([]byte(SudoersOpPrefix + upper + "\n")); ok {
		t.Fatal("uppercase token accepted")
	}
}

func TestParseJITSudoersExpiryStrictDecimal(t *testing.T) {
	for _, bad := range []string{"123abc", "0x10", "0", "-5", "+5", "", "12 3", "99999999999999999999"} {
		if ts, ok := ParseJITSudoersExpiry([]byte(JITSudoersExpiryPrefix + bad + "\nops ALL=(ALL) NOPASSWD:ALL\n")); ok {
			t.Fatalf("accepted %q as %d", bad, ts)
		}
	}
	if ts, ok := ParseJITSudoersExpiry([]byte(JITSudoersExpiryPrefix + "  1700000120  \n")); !ok || ts != 1700000120 {
		t.Fatalf("decimal: %d ok=%v", ts, ok)
	}
	content := JITSudoersExpiryPrefix + "123abc\n" + JITSudoersExpiryPrefix + "0x10\n" + JITSudoersExpiryPrefix + "1700000120\n"
	if ts, ok := ParseJITSudoersExpiry([]byte(content)); !ok || ts != 1700000120 {
		t.Fatalf("later valid expiry not found: %d ok=%v", ts, ok)
	}
}
