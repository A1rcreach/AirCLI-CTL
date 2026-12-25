package plan

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

func TestSweepExpiredJITMissingStoreFails(t *testing.T) {
	if _, err := (&Hosts{}).SweepExpiredJIT(context.Background(), time.Now().Unix()); err == nil {
		t.Fatal("missing sudoers store must fail")
	}
}

// sudoersRollbackFixture runs a host.sudoers.put for alice's JIT slot that
// replaces the renewed (still valid) drop-in with an already expired one,
// leaving the operation open so the test can roll it back.
type sudoersRollbackFixture struct {
	fs      *hostfake.Files
	acc     *hostfake.Accounts
	h       *Hosts
	op      *journal.Op
	renewed []byte
	expired []byte
}

func newSudoersRollbackFixture(t *testing.T) *sudoersRollbackFixture {
	t.Helper()
	ctx := context.Background()
	fs := hostfake.NewFiles("/etc/sudoers.d", "/var/lib/airctl/backups")
	acc := hostfake.NewAccounts(fs)
	acc.AddUser("alice")
	now := time.Now().Unix()
	renewed := []byte(fmt.Sprintf("%s%d\nalice ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, now+3600))
	expired := []byte(fmt.Sprintf("%s%d\nalice ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, now-60))
	if err := acc.WriteSudoers(ctx, "jit-alice", renewed); err != nil {
		t.Fatal(err)
	}
	if err := fs.SetOwnerMode(acc.SudoersPath("jit-alice"), 0o400, 0, 0); err != nil {
		t.Fatal(err)
	}
	j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", hostfake.NewClock(time.Now()), &hostfake.IDs{})
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, OpsUser: "ops", OpsGroup: "ops"}
	h.RegisterCompensators(j)
	scope := journal.NewScope(j, func(tx port.Tx) port.Tx { return tx })
	j.Recoverer("test.sudoers", journal.Recoverer{})
	op, err := scope.Begin(ctx, "test.sudoers", "alice", 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	step := api.Step{Intent: api.IntentHostSudoersPut, Target: "alice"}
	payload := fmt.Sprintf(`{"slot":"jit","present":true,"expires_at":%d}`, now-60)
	step.Payload = []byte(payload)
	if _, err := h.Run(ctx, op, step); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := acc.ReadSudoers("jit-alice"); !bytes.Equal(got, expired) {
		t.Fatalf("step did not install expired content: %q", got)
	}
	return &sudoersRollbackFixture{fs: fs, acc: acc, h: h, op: op, renewed: renewed, expired: expired}
}

// TestSudoersRollbackIsSerializedWithConditionalDelete holds the expiry
// sweep between its decision to drop the expired content and the unlink,
// then rolls the plan step back. The rollback restore must wait for the
// sweep: it may neither be deleted by the sweep after restoring the
// renewed content, nor slip in while the sweep is deciding. Afterwards the
// rollback restores the pre-step state with its original mode.
func TestSudoersRollbackIsSerializedWithConditionalDelete(t *testing.T) {
	f := newSudoersRollbackFixture(t)
	ctx := context.Background()

	sweepHeld := make(chan struct{})
	releaseSweep := make(chan struct{})
	f.acc.BeforeSudoersUnlink = func(string) {
		close(sweepHeld)
		<-releaseSweep
	}
	sweepDone := make(chan error, 1)
	go func() {
		_, err := f.h.SweepExpiredJIT(ctx, time.Now().Unix())
		sweepDone <- err
	}()
	select {
	case <-sweepHeld:
	case <-time.After(5 * time.Second):
		t.Fatal("sweep did not reach the conditional delete")
	}

	abortDone := make(chan error, 1)
	go func() { abortDone <- f.op.Abort(ctx, fmt.Errorf("boom")) }()

	// A serialized rollback is blocked on sudoersMu until the sweep
	// releases it, so the abort cannot finish while the sweep is held.
	rollbackWhileHeld := false
	var abortErr error
	select {
	case abortErr = <-abortDone:
		rollbackWhileHeld = true
	case <-time.After(time.Second):
	}

	close(releaseSweep)
	if err := <-sweepDone; err != nil {
		t.Fatal(err)
	}
	if !rollbackWhileHeld {
		select {
		case abortErr = <-abortDone:
		case <-time.After(5 * time.Second):
			t.Fatal("rollback did not finish after the sweep released the drop-in")
		}
	}
	if abortErr == nil {
		t.Fatal("abort returns the cause")
	}

	got, ok, err := f.acc.ReadSudoers("jit-alice")
	if err != nil {
		t.Fatal(err)
	}
	if rollbackWhileHeld || !ok || !bytes.Equal(got, f.renewed) {
		t.Fatalf("renewed drop-in lost: rollbackWhileSweepHeld=%v present=%v content=%q", rollbackWhileHeld, ok, got)
	}
	fi, err := f.fs.Stat(f.acc.SudoersPath("jit-alice"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode != 0o400 {
		t.Fatalf("rollback must keep the original mode, got %o", fi.Mode)
	}
}

// TestSudoersRollbackRemovesDropInAbsentBeforeStep checks the other half of
// the dedicated undo: when the drop-in did not exist before the step, the
// rollback removes it.
func TestSudoersRollbackRemovesDropInAbsentBeforeStep(t *testing.T) {
	ctx := context.Background()
	fs := hostfake.NewFiles("/etc/sudoers.d", "/var/lib/airctl/backups")
	acc := hostfake.NewAccounts(fs)
	acc.AddUser("alice")
	j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", hostfake.NewClock(time.Now()), &hostfake.IDs{})
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, OpsUser: "ops", OpsGroup: "ops"}
	h.RegisterCompensators(j)
	scope := journal.NewScope(j, func(tx port.Tx) port.Tx { return tx })
	j.Recoverer("test.sudoers", journal.Recoverer{})
	op, err := scope.Begin(ctx, "test.sudoers", "alice", 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	step := api.Step{Intent: api.IntentHostSudoersPut, Target: "alice", Payload: []byte(`{"slot":"jit","present":true,"expires_at":4102444800}`)}
	if _, err := h.Run(ctx, op, step); err != nil {
		t.Fatal(err)
	}
	_ = op.Abort(ctx, fmt.Errorf("boom"))
	if _, ok, err := acc.ReadSudoers("jit-alice"); err != nil || ok {
		t.Fatalf("rollback must remove a drop-in that was absent before: ok=%v err=%v", ok, err)
	}
}
