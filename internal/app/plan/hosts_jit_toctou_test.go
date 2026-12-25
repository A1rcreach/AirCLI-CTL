package plan

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// renewBetweenReadAndRemove models a JIT write that lands after the sweep
// observed an expired drop-in and before it deletes.
type renewBetweenReadAndRemove struct {
	spi.Sudoers
	acc   *hostfake.Accounts
	later []byte
}

func (r renewBetweenReadAndRemove) renew(name string) {
	_ = r.acc.WriteSudoers(context.Background(), name, r.later)
}

func (r renewBetweenReadAndRemove) ReadSudoers(name string) ([]byte, bool, error) {
	b, ok, err := r.acc.ReadSudoers(name)
	if err == nil && ok {
		r.renew(name)
	}
	return b, ok, err
}

func (r renewBetweenReadAndRemove) RemoveSudoersIf(name string, drop func([]byte) bool) (bool, error) {
	// A renewal that wins the race is visible to the conditional remove.
	r.renew(name)
	return r.acc.RemoveSudoersIf(name, drop)
}

func TestSweepExpiredJITKeepsDropInRenewedAfterRead(t *testing.T) {
	fs := hostfake.NewFiles("/etc/sudoers.d")
	acc := &hostfake.Accounts{FS: fs}
	ctx := context.Background()
	now := time.Now().Unix()
	expired := fmt.Sprintf("%s%d\nops ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, now-60)
	later := fmt.Sprintf("%s%d\nops ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, now+3600)
	if err := acc.WriteSudoers(ctx, "jit-alice", []byte(expired)); err != nil {
		t.Fatal(err)
	}
	h := &Hosts{Sudoers: renewBetweenReadAndRemove{Sudoers: acc, acc: acc, later: []byte(later)}}
	if _, err := h.SweepExpiredJIT(ctx, now); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := acc.ReadSudoers("jit-alice"); err != nil || !ok {
		t.Fatalf("renewed drop-in was deleted: ok=%v err=%v", ok, err)
	}
}

func TestSweepExpiredJITMissingStoreFails(t *testing.T) {
	if _, err := (&Hosts{}).SweepExpiredJIT(context.Background(), time.Now().Unix()); err == nil {
		t.Fatal("missing sudoers store must fail")
	}
}
