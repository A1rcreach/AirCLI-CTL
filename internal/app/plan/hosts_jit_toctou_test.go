package plan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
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
	if err := acc.SeedSudoers("jit-alice", renewed); err != nil {
		t.Fatal(err)
	}
	if err := fs.SetOwnerMode(acc.SudoersPath("jit-alice"), 0o400, 0, 0); err != nil {
		t.Fatal(err)
	}
	j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", clk, &hostfake.IDs{})
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, IDs: &hostfake.IDs{}, Journal: j, OpsUser: "ops", OpsGroup: "ops"}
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
	got, _, _ := acc.ReadSudoers("jit-alice")
	if exp, ok := ParseJITSudoersExpiry(got); !ok || exp != now.Unix()-60 {
		t.Fatalf("step did not install expired content: %q", got)
	}
	if _, ok := ParseSudoersOpToken(got); !ok {
		t.Fatalf("step did not stamp an operation token: %q", got)
	}
	return &sudoersRollbackFixture{fs: fs, acc: acc, clk: clk, h: h, op: op, renewed: renewed}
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
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, IDs: &hostfake.IDs{}, Journal: j, OpsUser: "ops", OpsGroup: "ops"}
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

// TestSudoersSweepBetweenCaptureAndWriteRejectedByCAS interleaves an expiry
// sweep between CaptureSudoers and ReplaceSudoersIfMatch: the sweep removes
// the expired prior drop-in, so CAS must reject the overwrite with
// fault.Conflict, and aborting the op must leave the drop-in absent (neither
// reinstating the expired NOPASSWD nor leaving the failed step's new grant).
func TestSudoersSweepBetweenCaptureAndWriteRejectedByCAS(t *testing.T) {
	ctx := context.Background()
	fs := hostfake.NewFiles("/etc/sudoers.d", "/var/lib/airctl/backups")
	acc := hostfake.NewAccounts(fs)
	acc.AddUser("alice")
	now := time.Now()
	clk := hostfake.NewClock(now)
	expired := []byte(fmt.Sprintf("%s%d\nalice ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, now.Unix()-60))
	if err := acc.SeedSudoers("jit-alice", expired); err != nil {
		t.Fatal(err)
	}
	j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", clk, &hostfake.IDs{})
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, IDs: &hostfake.IDs{}, Journal: j, OpsUser: "ops", OpsGroup: "ops"}
	h.RegisterCompensators(j)
	scope := journal.NewScope(j, func(tx port.Tx) port.Tx { return tx })
	j.Recoverer("test.sudoers", journal.Recoverer{})

	swept := false
	acc.AfterSudoersCapture = func(name string) {
		if name != "jit-alice" || swept {
			return
		}
		swept = true
		n, err := h.SweepExpiredJIT(ctx, clk.Now().Unix())
		if err != nil || n != 1 {
			t.Errorf("interleaved sweep: removed=%d err=%v", n, err)
		}
	}

	op, err := scope.Begin(ctx, "test.sudoers", "alice", 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	renewAt := now.Unix() + 3600
	step := api.Step{
		Intent:  api.IntentHostSudoersPut,
		Target:  "alice",
		Payload: []byte(fmt.Sprintf("{\"slot\":\"jit\",\"present\":true,\"expires_at\":%d}", renewAt)),
	}
	_, runErr := h.Run(ctx, op, step)
	if !errors.Is(runErr, fault.Conflict) {
		t.Fatalf("expected fault.Conflict when sweep removed before, got %v", runErr)
	}
	if !swept {
		t.Fatal("interleaved sweep hook did not fire")
	}
	if _, ok, err := acc.ReadSudoers("jit-alice"); err != nil || ok {
		t.Fatalf("CAS conflict must leave drop-in absent: ok=%v err=%v", ok, err)
	}
	if err := op.Abort(ctx, runErr); err == nil {
		t.Fatal("abort returns the cause")
	}
	if _, ok, err := acc.ReadSudoers("jit-alice"); err != nil || ok {
		t.Fatalf("after abort, neither expired NOPASSWD nor failed grant may exist: ok=%v err=%v", ok, err)
	}
}

// TestSudoersRollbackDoesNotReinstateExpiredBefore checks that when an
// already-expired JIT drop-in is overwritten by a new valid JIT and the op
// subsequently aborts, rollback leaves the drop-in absent instead of
// reinstating the expired NOPASSWD.
func TestSudoersRollbackDoesNotReinstateExpiredBefore(t *testing.T) {
	ctx := context.Background()
	fs := hostfake.NewFiles("/etc/sudoers.d", "/var/lib/airctl/backups")
	acc := hostfake.NewAccounts(fs)
	acc.AddUser("alice")
	now := time.Now()
	clk := hostfake.NewClock(now)
	expired := []byte(fmt.Sprintf("%s%d\nalice ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, now.Unix()-60))
	if err := acc.SeedSudoers("jit-alice", expired); err != nil {
		t.Fatal(err)
	}
	if err := fs.SetOwnerMode(acc.SudoersPath("jit-alice"), 0o400, 7, 7); err != nil {
		t.Fatal(err)
	}
	j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", clk, &hostfake.IDs{})
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, IDs: &hostfake.IDs{}, Journal: j, OpsUser: "ops", OpsGroup: "ops"}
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

// TestSudoersPostInstallFailureRestoresValidBefore verifies P1-2: when
// post-install visudo -cq fails, a valid prior drop-in (permanent or
// unexpired JIT) is restored in-lock with its original mode/uid/gid, and
// subsequent op.Abort leaves it intact; whereas an expired prior JIT is
// removed rather than written back.
func TestSudoersPostInstallFailureRestoresValidBefore(t *testing.T) {
	ctx := context.Background()
	now := time.Now()

	t.Run("valid permanent drop-in restored", func(t *testing.T) {
		fs := hostfake.NewFiles("/etc/sudoers.d", "/var/lib/airctl/backups")
		acc := hostfake.NewAccounts(fs)
		acc.AddUser("alice")
		clk := hostfake.NewClock(now)
		orig := []byte("alice ALL=(ALL) NOPASSWD:/usr/bin/id\n")
		if err := acc.SeedSudoers("alice", orig); err != nil {
			t.Fatal(err)
		}
		if err := fs.SetOwnerMode(acc.SudoersPath("alice"), 0o400, 7, 9); err != nil {
			t.Fatal(err)
		}
		acc.ValidateSudoersPostInstall = func(string, []byte) error {
			return fmt.Errorf("simulated visudo -cq failure")
		}
		j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", clk, &hostfake.IDs{})
		h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, IDs: &hostfake.IDs{}, Journal: j, OpsUser: "ops", OpsGroup: "ops"}
		h.RegisterCompensators(j)
		scope := journal.NewScope(j, func(tx port.Tx) port.Tx { return tx })
		j.Recoverer("test.sudoers", journal.Recoverer{})
		op, err := scope.Begin(ctx, "test.sudoers", "alice", 0, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		step := api.Step{Intent: api.IntentHostSudoersPut, Target: "alice", Payload: []byte(`{"present":true}`)}
		_, runErr := h.Run(ctx, op, step)
		if runErr == nil {
			t.Fatal("expected post-install visudo failure")
		}
		got, ok, err := acc.ReadSudoers("alice")
		if err != nil || !ok || !bytes.Equal(got, orig) {
			t.Fatalf("prior valid drop-in not restored: ok=%v got=%q err=%v", ok, got, err)
		}
		fi, err := fs.Stat(acc.SudoersPath("alice"))
		if err != nil || fi.Mode != 0o400 || fi.UID != 7 || fi.GID != 9 {
			t.Fatalf("prior mode/owner lost: fi=%+v err=%v", fi, err)
		}
		if err := op.Abort(ctx, runErr); err == nil {
			t.Fatal("abort returns the cause")
		}
		got, ok, err = acc.ReadSudoers("alice")
		if err != nil || !ok || !bytes.Equal(got, orig) {
			t.Fatalf("abort must keep restored valid drop-in: ok=%v got=%q err=%v", ok, got, err)
		}
		fi, err = fs.Stat(acc.SudoersPath("alice"))
		if err != nil || fi.Mode != 0o400 || fi.UID != 7 || fi.GID != 9 {
			t.Fatalf("abort must keep restored mode/owner: fi=%+v err=%v", fi, err)
		}
	})

	t.Run("valid unexpired JIT restored", func(t *testing.T) {
		fs := hostfake.NewFiles("/etc/sudoers.d", "/var/lib/airctl/backups")
		acc := hostfake.NewAccounts(fs)
		acc.AddUser("alice")
		clk := hostfake.NewClock(now)
		orig := []byte(fmt.Sprintf("%s%d\nalice ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, now.Unix()+1800))
		if err := acc.SeedSudoers("jit-alice", orig); err != nil {
			t.Fatal(err)
		}
		if err := fs.SetOwnerMode(acc.SudoersPath("jit-alice"), 0o400, 3, 4); err != nil {
			t.Fatal(err)
		}
		acc.ValidateSudoersPostInstall = func(string, []byte) error {
			return fmt.Errorf("simulated visudo -cq failure")
		}
		j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", clk, &hostfake.IDs{})
		h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, IDs: &hostfake.IDs{}, Journal: j, OpsUser: "ops", OpsGroup: "ops"}
		h.RegisterCompensators(j)
		scope := journal.NewScope(j, func(tx port.Tx) port.Tx { return tx })
		j.Recoverer("test.sudoers", journal.Recoverer{})
		op, err := scope.Begin(ctx, "test.sudoers", "alice", 0, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		step := api.Step{
			Intent:  api.IntentHostSudoersPut,
			Target:  "alice",
			Payload: []byte(fmt.Sprintf("{\"slot\":\"jit\",\"present\":true,\"expires_at\":%d}", now.Unix()+3600)),
		}
		_, runErr := h.Run(ctx, op, step)
		if runErr == nil {
			t.Fatal("expected post-install visudo failure")
		}
		got, ok, err := acc.ReadSudoers("jit-alice")
		if err != nil || !ok || !bytes.Equal(got, orig) {
			t.Fatalf("prior valid JIT not restored: ok=%v got=%q err=%v", ok, got, err)
		}
		fi, err := fs.Stat(acc.SudoersPath("jit-alice"))
		if err != nil || fi.Mode != 0o400 || fi.UID != 3 || fi.GID != 4 {
			t.Fatalf("prior JIT mode/owner lost: fi=%+v err=%v", fi, err)
		}
		_ = op.Abort(ctx, runErr)
		got, ok, err = acc.ReadSudoers("jit-alice")
		if err != nil || !ok || !bytes.Equal(got, orig) {
			t.Fatalf("abort must keep restored valid JIT: ok=%v got=%q err=%v", ok, got, err)
		}
	})

	t.Run("expired prior JIT removed on post-install failure", func(t *testing.T) {
		fs := hostfake.NewFiles("/etc/sudoers.d", "/var/lib/airctl/backups")
		acc := hostfake.NewAccounts(fs)
		acc.AddUser("alice")
		clk := hostfake.NewClock(now)
		expired := []byte(fmt.Sprintf("%s%d\nalice ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, now.Unix()-60))
		if err := acc.SeedSudoers("jit-alice", expired); err != nil {
			t.Fatal(err)
		}
		acc.ValidateSudoersPostInstall = func(string, []byte) error {
			return fmt.Errorf("simulated visudo -cq failure")
		}
		j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", clk, &hostfake.IDs{})
		h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, IDs: &hostfake.IDs{}, Journal: j, OpsUser: "ops", OpsGroup: "ops"}
		h.RegisterCompensators(j)
		scope := journal.NewScope(j, func(tx port.Tx) port.Tx { return tx })
		j.Recoverer("test.sudoers", journal.Recoverer{})
		op, err := scope.Begin(ctx, "test.sudoers", "alice", 0, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		step := api.Step{
			Intent:  api.IntentHostSudoersPut,
			Target:  "alice",
			Payload: []byte(fmt.Sprintf("{\"slot\":\"jit\",\"present\":true,\"expires_at\":%d}", now.Unix()+3600)),
		}
		_, runErr := h.Run(ctx, op, step)
		if runErr == nil {
			t.Fatal("expected post-install visudo failure")
		}
		if _, ok, err := acc.ReadSudoers("jit-alice"); err != nil || ok {
			t.Fatalf("expired prior JIT must be removed on post-install failure: ok=%v err=%v", ok, err)
		}
		_ = op.Abort(ctx, runErr)
		if _, ok, err := acc.ReadSudoers("jit-alice"); err != nil || ok {
			t.Fatalf("abort must keep expired prior JIT absent: ok=%v err=%v", ok, err)
		}
	})
}

// TestSudoersRollbackIsNoOpWhenWriteNeverRan verifies P1-1 WAL safety:
// undo is persisted BEFORE the CAS write; if the process crashes before the
// write runs, recovery/Abort sees the live drop-in still equals before (not
// after) and leaves the valid before untouched.
func TestSudoersRollbackIsNoOpWhenWriteNeverRan(t *testing.T) {
	ctx := context.Background()
	fs := hostfake.NewFiles("/etc/sudoers.d", "/var/lib/airctl/backups")
	acc := hostfake.NewAccounts(fs)
	acc.AddUser("alice")
	now := time.Now()
	clk := hostfake.NewClock(now)
	orig := []byte("alice ALL=(ALL) NOPASSWD:/usr/bin/id\n")
	if err := acc.SeedSudoers("alice", orig); err != nil {
		t.Fatal(err)
	}
	if err := fs.SetOwnerMode(acc.SudoersPath("alice"), 0o400, 5, 6); err != nil {
		t.Fatal(err)
	}
	j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", clk, &hostfake.IDs{})
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, IDs: &hostfake.IDs{}, Journal: j, OpsUser: "ops", OpsGroup: "ops"}
	h.RegisterCompensators(j)
	scope := journal.NewScope(j, func(tx port.Tx) port.Tx { return tx })
	j.Recoverer("test.sudoers", journal.Recoverer{})
	op, err := scope.Begin(ctx, "test.sudoers", "alice", 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	before, err := acc.CaptureSudoers("alice")
	if err != nil {
		t.Fatal(err)
	}
	plannedAfter := []byte("alice ALL=(ALL) NOPASSWD:ALL\n")
	undoStep, err := h.sudoersUndoStep(op, "alice", before, true, plannedAfter, (&hostfake.IDs{}).Token())
	if err != nil {
		t.Fatal(err)
	}
	if err := op.Undo(ctx, undoStep); err != nil {
		t.Fatal(err)
	}
	// Simulate crash before ReplaceSudoersIfMatch runs: disk still holds orig.
	if err := op.Abort(ctx, fmt.Errorf("crash before write")); err == nil {
		t.Fatal("abort returns the cause")
	}
	got, ok, err := acc.ReadSudoers("alice")
	if err != nil || !ok || !bytes.Equal(got, orig) {
		t.Fatalf("unwritten step abort must leave before untouched: ok=%v got=%q err=%v", ok, got, err)
	}
	fi, err := fs.Stat(acc.SudoersPath("alice"))
	if err != nil || fi.Mode != 0o400 || fi.UID != 5 || fi.GID != 6 {
		t.Fatalf("unwritten step abort must preserve mode/owner: fi=%+v err=%v", fi, err)
	}
}

// TestSudoersNilClockReturnsError verifies that a nil Clock returns an
// explicit error on both apply and compensate paths instead of panicking or
// silently falling back to time.Now().
func TestSudoersNilClockReturnsError(t *testing.T) {
	ctx := context.Background()
	fs := hostfake.NewFiles("/etc/sudoers.d", "/var/lib/airctl/backups")
	acc := hostfake.NewAccounts(fs)
	acc.AddUser("alice")
	clk := hostfake.NewClock(time.Now())
	j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", clk, &hostfake.IDs{})
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: nil, IDs: &hostfake.IDs{}, Journal: j, OpsUser: "ops", OpsGroup: "ops"}
	h.RegisterCompensators(j)
	scope := journal.NewScope(j, func(tx port.Tx) port.Tx { return tx })
	j.Recoverer("test.sudoers", journal.Recoverer{})
	op, err := scope.Begin(ctx, "test.sudoers", "alice", 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	step := api.Step{Intent: api.IntentHostSudoersPut, Target: "alice", Payload: []byte(`{"present":true}`)}
	if _, err := h.Run(ctx, op, step); err == nil {
		t.Fatal("nil Clock must fail sudoers step explicitly")
	}
	if _, ok, err := acc.ReadSudoers("alice"); err != nil || ok {
		t.Fatalf("nil Clock must not touch disk: ok=%v err=%v", ok, err)
	}
	if err := h.revertSudoers(sudoersRestore{Name: "alice"}, nil); err == nil {
		t.Fatal("nil Clock must fail revertSudoers explicitly")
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
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, IDs: &hostfake.IDs{}, Journal: j, OpsUser: "ops", OpsGroup: "ops"}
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
	if err := acc.SeedSudoers("jit-alice", later); err != nil {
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
