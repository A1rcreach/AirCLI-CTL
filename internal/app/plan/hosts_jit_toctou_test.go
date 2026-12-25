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
	clk     *hostfake.Clock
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
	now := time.Now()
	clk := hostfake.NewClock(now)
	renewed := []byte(fmt.Sprintf("%s%d\nalice ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, now.Unix()+3600))
	expired := []byte(fmt.Sprintf("%s%d\nalice ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, now.Unix()-60))
	if err := acc.WriteSudoers(ctx, "jit-alice", renewed); err != nil {
		t.Fatal(err)
	}
	if err := fs.SetOwnerMode(acc.SudoersPath("jit-alice"), 0o400, 0, 0); err != nil {
		t.Fatal(err)
	}
	j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", clk, &hostfake.IDs{})
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, OpsUser: "ops", OpsGroup: "ops"}
	h.RegisterCompensators(j)
	scope := journal.NewScope(j, func(tx port.Tx) port.Tx { return tx })
	j.Recoverer("test.sudoers", journal.Recoverer{})
	op, err := scope.Begin(ctx, "test.sudoers", "alice", 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	step := api.Step{Intent: api.IntentHostSudoersPut, Target: "alice"}
	payload := fmt.Sprintf("{\"slot\":\"jit\",\"present\":true,\"expires_at\":%d}", now.Unix()-60)
	step.Payload = []byte(payload)
	if _, err := h.Run(ctx, op, step); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := acc.ReadSudoers("jit-alice"); !bytes.Equal(got, expired) {
		t.Fatalf("step did not install expired content: %q", got)
	}
	return &sudoersRollbackFixture{fs: fs, acc: acc, clk: clk, h: h, op: op, renewed: renewed, expired: expired}
}

// TestSudoersRollbackIsSerializedWithConditionalDelete holds the expiry
// sweep between its decision to drop the expired content and the unlink,
// then rolls the plan step back. The rollback restore must wait for the
// sweep: it may neither be deleted by the sweep after restoring the
// renewed content, nor slip in while the sweep is deciding. Afterwards the
// rollback restores the pre-step state with its original mode.
//
// Handshake (no sleep-duration oracle): RevertSudoers signals that it has
// entered before taking sudoersMu; while the sweep still holds the lock the
// abort must not have completed.
func TestSudoersRollbackIsSerializedWithConditionalDelete(t *testing.T) {
	f := newSudoersRollbackFixture(t)
	ctx := context.Background()

	sweepHeld := make(chan struct{})
	releaseSweep := make(chan struct{})
	f.acc.BeforeSudoersUnlink = func(string) {
		close(sweepHeld)
		<-releaseSweep
	}
	revertAttempted := make(chan struct{})
	f.acc.BeforeSudoersRevertAttempt = func(string) {
		close(revertAttempted)
	}
	sweepDone := make(chan error, 1)
	go func() {
		_, err := f.h.SweepExpiredJIT(ctx, f.clk.Now().Unix())
		sweepDone <- err
	}()
	select {
	case <-sweepHeld:
	case <-time.After(5 * time.Second):
		t.Fatal("sweep did not reach the conditional delete")
	}

	abortDone := make(chan error, 1)
	go func() { abortDone <- f.op.Abort(ctx, fmt.Errorf("boom")) }()

	select {
	case <-revertAttempted:
	case <-time.After(5 * time.Second):
		t.Fatal("rollback did not enter RevertSudoers while the sweep held the lock")
	}
	select {
	case err := <-abortDone:
		t.Fatalf("rollback completed while sweep still held sudoersMu: %v", err)
	default:
	}

	close(releaseSweep)
	if err := <-sweepDone; err != nil {
		t.Fatal(err)
	}
	var abortErr error
	select {
	case abortErr = <-abortDone:
	case <-time.After(5 * time.Second):
		t.Fatal("rollback did not finish after the sweep released the drop-in")
	}
	if abortErr == nil {
		t.Fatal("abort returns the cause")
	}

	got, ok, err := f.acc.ReadSudoers("jit-alice")
	if err != nil {
		t.Fatal(err)
	}
	if !ok || !bytes.Equal(got, f.renewed) {
		t.Fatalf("renewed drop-in lost: present=%v content=%q", ok, got)
	}
	fi, err := f.fs.Stat(f.acc.SudoersPath("jit-alice"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode != 0o400 {
		t.Fatalf("rollback must keep the original mode, got %o", fi.Mode)
	}
	if fi.UID != 0 || fi.GID != 0 {
		t.Fatalf("rollback must keep the original owner, got uid=%d gid=%d", fi.UID, fi.GID)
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
	clk := hostfake.NewClock(time.Now())
	j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", clk, &hostfake.IDs{})
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, OpsUser: "ops", OpsGroup: "ops"}
	h.RegisterCompensators(j)
	scope := journal.NewScope(j, func(tx port.Tx) port.Tx { return tx })
	j.Recoverer("test.sudoers", journal.Recoverer{})
	op, err := scope.Begin(ctx, "test.sudoers", "alice", 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	step := api.Step{Intent: api.IntentHostSudoersPut, Target: "alice", Payload: []byte("{\"slot\":\"jit\",\"present\":true,\"expires_at\":4102444800}")}
	if _, err := h.Run(ctx, op, step); err != nil {
		t.Fatal(err)
	}
	_ = op.Abort(ctx, fmt.Errorf("boom"))
	if _, ok, err := acc.ReadSudoers("jit-alice"); err != nil || ok {
		t.Fatalf("rollback must remove a drop-in that was absent before: ok=%v err=%v", ok, err)
	}
}

// TestSudoersRollbackAfterSweepBetweenCaptureAndWrite locks the P1 invariant:
// when the prior state is an already-expired JIT, rollback must leave the
// drop-in absent — neither reinstating the expired NOPASSWD nor leaving the
// failed step's new grant. ReplaceSudoers closes the capture/sweep/write
// window by holding sudoersMu across capture and mutation; the residual
// hazard on e8f3cf00 was unconditional restore of the expired snapshot, which
// this test still catches without needing the sweep to interleave.
func TestSudoersRollbackAfterSweepBetweenCaptureAndWrite(t *testing.T) {
	ctx := context.Background()
	fs := hostfake.NewFiles("/etc/sudoers.d", "/var/lib/airctl/backups")
	acc := hostfake.NewAccounts(fs)
	acc.AddUser("alice")
	now := time.Now()
	clk := hostfake.NewClock(now)
	expired := []byte(fmt.Sprintf("%s%d\nalice ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, now.Unix()-60))
	if err := acc.WriteSudoers(ctx, "jit-alice", expired); err != nil {
		t.Fatal(err)
	}
	if err := fs.SetOwnerMode(acc.SudoersPath("jit-alice"), 0o400, 7, 7); err != nil {
		t.Fatal(err)
	}
	j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", clk, &hostfake.IDs{})
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, OpsUser: "ops", OpsGroup: "ops"}
	h.RegisterCompensators(j)
	scope := journal.NewScope(j, func(tx port.Tx) port.Tx { return tx })
	j.Recoverer("test.sudoers", journal.Recoverer{})

	op, err := scope.Begin(ctx, "test.sudoers", "alice", 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	renewAt := now.Unix() + 3600
	payload := fmt.Sprintf("{\"slot\":\"jit\",\"present\":true,\"expires_at\":%d}", renewAt)
	step := api.Step{Intent: api.IntentHostSudoersPut, Target: "alice", Payload: []byte(payload)}
	if _, err := h.Run(ctx, op, step); err != nil {
		t.Fatal(err)
	}
	got, ok, err := acc.ReadSudoers("jit-alice")
	if err != nil || !ok {
		t.Fatalf("step should have written the renewed drop-in: ok=%v err=%v", ok, err)
	}
	if exp, parsed := ParseJITSudoersExpiry(got); !parsed || exp != renewAt {
		t.Fatalf("renewed content missing: %q", got)
	}
	fi, err := fs.Stat(acc.SudoersPath("jit-alice"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode != 0o440 {
		t.Fatalf("new grant mode: got %o want 0440", fi.Mode)
	}

	if err := op.Abort(ctx, fmt.Errorf("boom")); err == nil {
		t.Fatal("abort returns the cause")
	}
	if _, ok, err := acc.ReadSudoers("jit-alice"); err != nil || ok {
		t.Fatalf("rollback must not reinstate expired NOPASSWD or leave the failed grant: ok=%v err=%v", ok, err)
	}
}

// TestSudoersRollbackDoesNotOverwriteLaterGrant checks invariant 4: after
// this step's grant is replaced by a later committed change, aborting the
// first operation must leave the later grant alone.
func TestSudoersRollbackDoesNotOverwriteLaterGrant(t *testing.T) {
	ctx := context.Background()
	fs := hostfake.NewFiles("/etc/sudoers.d", "/var/lib/airctl/backups")
	acc := hostfake.NewAccounts(fs)
	acc.AddUser("alice")
	now := time.Now()
	clk := hostfake.NewClock(now)
	j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", clk, &hostfake.IDs{})
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, OpsUser: "ops", OpsGroup: "ops"}
	h.RegisterCompensators(j)
	scope := journal.NewScope(j, func(tx port.Tx) port.Tx { return tx })
	j.Recoverer("test.sudoers", journal.Recoverer{})

	op1, err := scope.Begin(ctx, "test.sudoers", "alice", 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	firstAt := now.Unix() + 3600
	step1 := api.Step{Intent: api.IntentHostSudoersPut, Target: "alice",
		Payload: []byte(fmt.Sprintf("{\"slot\":\"jit\",\"present\":true,\"expires_at\":%d}", firstAt))}
	if _, err := h.Run(ctx, op1, step1); err != nil {
		t.Fatal(err)
	}

	later := []byte(fmt.Sprintf("%s%d\nalice ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, now.Unix()+7200))
	if err := acc.WriteSudoers(ctx, "jit-alice", later); err != nil {
		t.Fatal(err)
	}

	if err := op1.Abort(ctx, fmt.Errorf("boom")); err == nil {
		t.Fatal("abort returns the cause")
	}
	got, ok, err := acc.ReadSudoers("jit-alice")
	if err != nil || !ok || !bytes.Equal(got, later) {
		t.Fatalf("later grant overwritten: ok=%v content=%q", ok, got)
	}
}
