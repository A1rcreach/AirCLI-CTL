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

type sudoersEnv struct {
	fs    *hostfake.Files
	acc   *hostfake.Accounts
	clk   *hostfake.Clock
	j     *journal.Journal
	h     *Hosts
	scope journal.Scope[port.Tx]
	now   time.Time
}

func newSudoersEnv(t *testing.T) *sudoersEnv {
	t.Helper()
	fs := hostfake.NewFiles("/etc/sudoers.d", "/var/lib/airctl/backups")
	acc := hostfake.NewAccounts(fs)
	acc.AddUser("alice")
	now := time.Unix(1_800_000_000, 0)
	clk := hostfake.NewClock(now)
	j := journal.New(teststore.New(t), fs, "/var/lib/airctl/backups", clk, &hostfake.IDs{})
	h := &Hosts{Directory: acc, Users: acc, Groups: acc, Sudoers: acc, Clock: clk, IDs: &hostfake.IDs{}, Journal: j, OpsUser: "ops", OpsGroup: "ops"}
	h.RegisterCompensators(j)
	j.Recoverer("test.sudoers", journal.Recoverer{})
	return &sudoersEnv{fs: fs, acc: acc, clk: clk, j: j, h: h, scope: journal.NewScope(j, func(tx port.Tx) port.Tx { return tx }), now: now}
}

func (e *sudoersEnv) begin(t *testing.T) *journal.Op {
	t.Helper()
	op, err := e.scope.Begin(context.Background(), "test.sudoers", "alice", 0, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func sudoersStep(slot string, present bool, expiresAt int64) api.Step {
	var payload string
	switch {
	case !present && slot == "":
		payload = `{"present":false}`
	case !present:
		payload = fmt.Sprintf(`{"slot":%q,"present":false}`, slot)
	case slot == "jit":
		payload = fmt.Sprintf(`{"slot":"jit","present":true,"expires_at":%d}`, expiresAt)
	default:
		payload = `{"present":true}`
	}
	return api.Step{Intent: api.IntentHostSudoersPut, Target: "alice", Payload: []byte(payload)}
}

func (e *sudoersEnv) witnesses(t *testing.T) []string {
	t.Helper()
	ws, err := e.acc.ListSudoersWitnesses()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, w := range ws {
		out = append(out, w.Name+":"+w.Token)
	}
	return out
}

func jitBody(exp int64) []byte {
	return []byte(fmt.Sprintf("%s%d\nalice ALL=(ALL) NOPASSWD:ALL\n", JITSudoersExpiryPrefix, exp))
}

func TestSudoersClearConflictAfterExternalDeleteDoesNotRestore(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		slot string
		seed []byte
	}{
		{"A permanent", "", []byte("alice ALL=(ALL) NOPASSWD:ALL\n")},
		{"B unexpired JIT", "jit", jitBody(1_800_000_000 + 3600)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newSudoersEnv(t)
			drop := "alice"
			if tc.slot == "jit" {
				drop = "jit-alice"
			}
			if err := e.acc.SeedSudoers(drop, tc.seed); err != nil {
				t.Fatal(err)
			}
			e.acc.AfterSudoersCapture = func(name string) {
				if name == drop {
					_ = e.fs.Remove(e.acc.SudoersPath(drop))
				}
			}
			op := e.begin(t)
			_, err := e.h.Run(ctx, op, sudoersStep(tc.slot, false, 0))
			if !errors.Is(err, fault.Conflict) {
				t.Fatalf("want conflict, got %v", err)
			}
			if ws := e.witnesses(t); len(ws) != 0 {
				t.Fatalf("conflict must not create witness: %v", ws)
			}
			_ = op.Abort(ctx, err)
			if _, ok, err := e.acc.ReadSudoers(drop); err != nil || ok {
				t.Fatalf("abort resurrected externally deleted grant: ok=%v err=%v", ok, err)
			}
		})
	}
}

func TestSudoersReplaceConflictAfterExternalDeleteDoesNotRestore(t *testing.T) {
	ctx := context.Background()
	for _, expiredAfter := range []bool{true, false} {
		t.Run(fmt.Sprintf("expiredAfter=%v", expiredAfter), func(t *testing.T) {
			e := newSudoersEnv(t)
			before := jitBody(e.now.Unix() + 3600)
			if err := e.acc.SeedSudoers("jit-alice", before); err != nil {
				t.Fatal(err)
			}
			e.acc.AfterSudoersCapture = func(name string) {
				if name == "jit-alice" {
					_ = e.fs.Remove(e.acc.SudoersPath("jit-alice"))
				}
			}
			exp := e.now.Unix() + 1800
			if expiredAfter {
				exp = e.now.Unix() - 10
			}
			op := e.begin(t)
			_, err := e.h.Run(ctx, op, sudoersStep("jit", true, exp))
			if !errors.Is(err, fault.Conflict) {
				t.Fatalf("want conflict, got %v", err)
			}
			_ = op.Abort(ctx, err)
			if _, ok, err := e.acc.ReadSudoers("jit-alice"); err != nil || ok {
				t.Fatalf("abort resurrected before: ok=%v err=%v", ok, err)
			}
		})
	}
}

func TestSudoersClearCrashBeforeCASDoesNotRestoreExternalDelete(t *testing.T) {
	ctx := context.Background()
	e := newSudoersEnv(t)
	orig := []byte("alice ALL=(ALL) NOPASSWD:ALL\n")
	if err := e.acc.SeedSudoers("alice", orig); err != nil {
		t.Fatal(err)
	}
	e.acc.BeforeSudoersCAS = func(string) error {
		return errors.New("simulated crash before clear")
	}
	op := e.begin(t)
	if _, err := e.h.Run(ctx, op, sudoersStep("", false, 0)); err == nil {
		t.Fatal("expected simulated crash")
	}
	if err := e.fs.Remove(e.acc.SudoersPath("alice")); err != nil {
		t.Fatal(err)
	}
	rep, err := e.j.Recover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Failed) != 0 {
		t.Fatalf("recover failed: %+v", rep)
	}
	if _, ok, err := e.acc.ReadSudoers("alice"); err != nil || ok {
		t.Fatalf("recover resurrected externally deleted grant: ok=%v err=%v", ok, err)
	}
}

func TestSudoersReplaceConflictKeepsExternalIdenticalGrant(t *testing.T) {
	ctx := context.Background()
	e := newSudoersEnv(t)
	external := []byte("alice ALL=(ALL) NOPASSWD:ALL\n")
	e.acc.AfterSudoersCapture = func(name string) {
		if name == "alice" {
			_ = e.acc.SeedSudoers("alice", external)
		}
	}
	op := e.begin(t)
	_, err := e.h.Run(ctx, op, sudoersStep("", true, 0))
	if !errors.Is(err, fault.Conflict) {
		t.Fatalf("want conflict, got %v", err)
	}
	_ = op.Abort(ctx, err)
	got, ok, err := e.acc.ReadSudoers("alice")
	if err != nil || !ok || !bytes.Equal(got, external) {
		t.Fatalf("external grant overwritten: ok=%v got=%q err=%v", ok, got, err)
	}
}

func TestSudoersSweepWitnessLetsRollbackRestoreBefore(t *testing.T) {
	ctx := context.Background()
	e := newSudoersEnv(t)
	before := []byte("alice ALL=(ALL) NOPASSWD:/usr/bin/id\n")
	if err := e.acc.SeedSudoers("jit-alice", before); err != nil {
		t.Fatal(err)
	}
	if err := e.fs.SetOwnerMode(e.acc.SudoersPath("jit-alice"), 0o400, 1, 2); err != nil {
		t.Fatal(err)
	}
	op := e.begin(t)
	exp := e.now.Unix() + 60
	if _, err := e.h.Run(ctx, op, sudoersStep("jit", true, exp)); err != nil {
		t.Fatal(err)
	}
	got, ok, err := e.acc.ReadSudoers("jit-alice")
	if err != nil || !ok {
		t.Fatalf("after missing: ok=%v err=%v", ok, err)
	}
	tok, ok := ParseSudoersOpToken(got)
	if !ok {
		t.Fatalf("after missing token: %q", got)
	}
	e.clk.Set(e.now.Add(2 * time.Minute))
	n, err := e.h.SweepExpiredJIT(ctx, e.clk.Now().Unix())
	if err != nil || n != 1 {
		t.Fatalf("sweep removed=%d err=%v", n, err)
	}
	if _, ok, err := e.acc.ReadSudoers("jit-alice"); err != nil || ok {
		t.Fatalf("sweep should isolate expired after: ok=%v err=%v", ok, err)
	}
	witness, err := e.acc.WitnessSudoers("jit-alice", tok)
	if err != nil || !witness {
		t.Fatalf("unfinished op sweep must leave witness: %v %v", witness, err)
	}
	_ = op.Abort(ctx, errors.New("boom"))
	got, ok, err = e.acc.ReadSudoers("jit-alice")
	if err != nil || !ok || !bytes.Equal(got, before) {
		t.Fatalf("rollback did not restore before: ok=%v got=%q err=%v", ok, got, err)
	}
	fi, err := e.fs.Stat(e.acc.SudoersPath("jit-alice"))
	if err != nil || fi.Mode != 0o400 || fi.UID != 1 || fi.GID != 2 {
		t.Fatalf("mode/owner: %+v %v", fi, err)
	}
	if ws := e.witnesses(t); len(ws) != 0 {
		t.Fatalf("witness left after rollback: %v", ws)
	}
}

func TestSudoersExternalDeleteOfExpiredAfterDoesNotRestore(t *testing.T) {
	ctx := context.Background()
	e := newSudoersEnv(t)
	before := []byte("alice ALL=(ALL) NOPASSWD:/usr/bin/id\n")
	if err := e.acc.SeedSudoers("jit-alice", before); err != nil {
		t.Fatal(err)
	}
	op := e.begin(t)
	if _, err := e.h.Run(ctx, op, sudoersStep("jit", true, e.now.Unix()+60)); err != nil {
		t.Fatal(err)
	}
	e.clk.Set(e.now.Add(2 * time.Minute))
	if err := e.fs.Remove(e.acc.SudoersPath("jit-alice")); err != nil {
		t.Fatal(err)
	}
	_ = op.Abort(ctx, errors.New("boom"))
	if _, ok, err := e.acc.ReadSudoers("jit-alice"); err != nil || ok {
		t.Fatalf("abort revived before after external delete: ok=%v err=%v", ok, err)
	}
}

func TestSudoersWitnessCleanupOnCommitAndSweep(t *testing.T) {
	ctx := context.Background()
	e := newSudoersEnv(t)
	orig := []byte("alice ALL=(ALL) NOPASSWD:ALL\n")
	if err := e.acc.SeedSudoers("alice", orig); err != nil {
		t.Fatal(err)
	}
	op := e.begin(t)
	if _, err := e.h.Run(ctx, op, sudoersStep("", false, 0)); err != nil {
		t.Fatal(err)
	}
	if ws := e.witnesses(t); len(ws) != 1 {
		t.Fatalf("clear should isolate witness, got %v", ws)
	}
	if err := op.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if ws := e.witnesses(t); len(ws) != 0 {
		t.Fatalf("commit must clean witness, got %v", ws)
	}

	// Orphan witness of a finished token is pruned; unfinished is kept.
	if err := e.acc.SeedSudoers("alice", orig); err != nil {
		t.Fatal(err)
	}
	op2 := e.begin(t)
	if _, err := e.h.Run(ctx, op2, sudoersStep("", false, 0)); err != nil {
		t.Fatal(err)
	}
	kept := e.witnesses(t)
	if len(kept) != 1 {
		t.Fatalf("want unfinished witness, got %v", kept)
	}
	if _, err := e.h.SweepExpiredJIT(ctx, e.clk.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if ws := e.witnesses(t); len(ws) != 1 {
		t.Fatalf("unfinished witness pruned: %v", ws)
	}
	_ = op2.Abort(ctx, errors.New("boom"))
	got, ok, err := e.acc.ReadSudoers("alice")
	if err != nil || !ok || !bytes.Equal(got, orig) {
		t.Fatalf("clear rollback should restore: ok=%v got=%q err=%v", ok, got, err)
	}

	// Simulate commit cleanup crash: commit, then recreate? Commit already removes.
	// Seed an orphan witness whose token is not unfinished.
	orphanTok := fmt.Sprintf("%064x", 99)
	if err := e.fs.WriteFile("/etc/sudoers.d/.airctl-undo-alice-"+orphanTok, orig, 0o440, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.h.SweepExpiredJIT(ctx, e.clk.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if ws := e.witnesses(t); len(ws) != 0 {
		t.Fatalf("orphan witness not pruned: %v", ws)
	}
}

func TestSudoersPostInstallFailureUsesLockedClock(t *testing.T) {
	ctx := context.Background()
	e := newSudoersEnv(t)
	beforeExp := e.now.Unix() + 30
	orig := jitBody(beforeExp)
	if err := e.acc.SeedSudoers("jit-alice", orig); err != nil {
		t.Fatal(err)
	}
	e.acc.ValidateSudoersPostInstall = func(string, []byte) error {
		e.clk.Set(e.now.Add(60 * time.Second))
		return errors.New("simulated visudo -cq failure")
	}
	op := e.begin(t)
	_, err := e.h.Run(ctx, op, sudoersStep("jit", true, e.now.Unix()+3600))
	if err == nil {
		t.Fatal("expected post-install failure")
	}
	if _, ok, err := e.acc.ReadSudoers("jit-alice"); err != nil || ok {
		t.Fatalf("just-expired before was written back: ok=%v err=%v", ok, err)
	}
	_ = op.Abort(ctx, err)
	if _, ok, err := e.acc.ReadSudoers("jit-alice"); err != nil || ok {
		t.Fatalf("abort revived expired before: ok=%v err=%v", ok, err)
	}
}

func witnessPath(name, tok string) string {
	return "/etc/sudoers.d/.airctl-undo-" + name + "-" + tok
}

func (e *sudoersEnv) onlyWitnessToken(t *testing.T, name string) string {
	t.Helper()
	ws, err := e.acc.ListSudoersWitnesses()
	if err != nil {
		t.Fatal(err)
	}
	var toks []string
	for _, w := range ws {
		if w.Name == name {
			toks = append(toks, w.Token)
		}
	}
	if len(toks) != 1 {
		t.Fatalf("want exactly one witness for %s, got %v", name, ws)
	}
	return toks[0]
}

func (e *sudoersEnv) recover(t *testing.T) {
	t.Helper()
	rep, err := e.j.Recover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Failed) != 0 {
		t.Fatalf("recover failed: %+v", rep)
	}
}

func (e *sudoersEnv) mustAbsent(t *testing.T, drop, msg string) {
	t.Helper()
	if _, ok, err := e.acc.ReadSudoers(drop); err != nil || ok {
		t.Fatalf("%s: ok=%v err=%v", msg, ok, err)
	}
}

func (e *sudoersEnv) mustContent(t *testing.T, drop string, want []byte, msg string) {
	t.Helper()
	got, ok, err := e.acc.ReadSudoers(drop)
	if err != nil || !ok || !bytes.Equal(got, want) {
		t.Fatalf("%s: ok=%v got=%q err=%v", msg, ok, got, err)
	}
}

// sweptReplace starts an unfinished replace of jit-alice over before, then
// lets the expiry sweep isolate the expired after-state into the witness.
func (e *sudoersEnv) sweptReplace(t *testing.T, before []byte) (*journal.Op, string) {
	t.Helper()
	ctx := context.Background()
	if err := e.acc.SeedSudoers("jit-alice", before); err != nil {
		t.Fatal(err)
	}
	op := e.begin(t)
	if _, err := e.h.Run(ctx, op, sudoersStep("jit", true, e.now.Unix()+60)); err != nil {
		t.Fatal(err)
	}
	e.clk.Set(e.now.Add(2 * time.Minute))
	if n, err := e.h.SweepExpiredJIT(ctx, e.clk.Now().Unix()); err != nil || n != 1 {
		t.Fatalf("sweep removed=%d err=%v", n, err)
	}
	tok := e.onlyWitnessToken(t, "jit-alice")
	e.mustAbsent(t, "jit-alice", "sweep should isolate expired after")
	return op, tok
}

func TestSudoersReplaceSweptRestoreLeavesNoWitness(t *testing.T) {
	ctx := context.Background()
	before := []byte("alice ALL=(ALL) NOPASSWD:/usr/bin/id\n")

	// Completed restore: witness is gone immediately.
	e := newSudoersEnv(t)
	op, _ := e.sweptReplace(t, before)
	_ = op.Abort(ctx, errors.New("boom"))
	e.mustContent(t, "jit-alice", before, "swept rollback should restore before")
	if ws := e.witnesses(t); len(ws) != 0 {
		t.Fatalf("witness left right after swept restore: %v", ws)
	}

	// Crash after before was written into the witness but before the
	// rename: live absent, witness holds before. Recover finishes the rename.
	e = newSudoersEnv(t)
	_, tok := e.sweptReplace(t, before)
	if err := e.fs.WriteFile(witnessPath("jit-alice", tok), before, 0o440, 0, 0); err != nil {
		t.Fatal(err)
	}
	e.recover(t)
	e.mustContent(t, "jit-alice", before, "recover should finish publishing before")
	if ws := e.witnesses(t); len(ws) != 0 {
		t.Fatalf("witness left after recover finished rename: %v", ws)
	}

	// Crash after restore completed (live=before, no witness) while the op
	// is still unfinished, then an external actor deletes live.
	e = newSudoersEnv(t)
	_, tok = e.sweptReplace(t, before)
	if err := e.fs.Remove(witnessPath("jit-alice", tok)); err != nil {
		t.Fatal(err)
	}
	if err := e.acc.SeedSudoers("jit-alice", before); err != nil {
		t.Fatal(err)
	}
	if err := e.fs.Remove(e.acc.SudoersPath("jit-alice")); err != nil {
		t.Fatal(err)
	}
	e.recover(t)
	e.mustAbsent(t, "jit-alice", "recover resurrected before deleted after restore")
}

func TestSudoersClearRestoreLeavesNoWitness(t *testing.T) {
	ctx := context.Background()
	orig := []byte("alice ALL=(ALL) NOPASSWD:ALL\n")

	e := newSudoersEnv(t)
	if err := e.acc.SeedSudoers("alice", orig); err != nil {
		t.Fatal(err)
	}
	op := e.begin(t)
	if _, err := e.h.Run(ctx, op, sudoersStep("", false, 0)); err != nil {
		t.Fatal(err)
	}
	_ = op.Abort(ctx, errors.New("boom"))
	e.mustContent(t, "alice", orig, "clear rollback should restore")
	if ws := e.witnesses(t); len(ws) != 0 {
		t.Fatalf("witness left right after clear restore: %v", ws)
	}

	// Restore completed while the op is still unfinished: the rename moved
	// the witness onto live. Then an external actor deletes live.
	e = newSudoersEnv(t)
	if err := e.acc.SeedSudoers("alice", orig); err != nil {
		t.Fatal(err)
	}
	op = e.begin(t)
	if _, err := e.h.Run(ctx, op, sudoersStep("", false, 0)); err != nil {
		t.Fatal(err)
	}
	tok := e.onlyWitnessToken(t, "alice")
	if err := e.fs.Rename(witnessPath("alice", tok), e.acc.SudoersPath("alice")); err != nil {
		t.Fatal(err)
	}
	if err := e.fs.Remove(e.acc.SudoersPath("alice")); err != nil {
		t.Fatal(err)
	}
	e.recover(t)
	e.mustAbsent(t, "alice", "recover resurrected grant deleted after clear restore")
	if ws := e.witnesses(t); len(ws) != 0 {
		t.Fatalf("witness reappeared: %v", ws)
	}
}

func TestSudoersClearCrashKeepsExternalNewGrant(t *testing.T) {
	ctx := context.Background()
	e := newSudoersEnv(t)
	orig := []byte("alice ALL=(ALL) NOPASSWD:ALL\n")
	if err := e.acc.SeedSudoers("alice", orig); err != nil {
		t.Fatal(err)
	}
	op := e.begin(t)
	if _, err := e.h.Run(ctx, op, sudoersStep("", false, 0)); err != nil {
		t.Fatal(err)
	}
	if ws := e.witnesses(t); len(ws) != 1 {
		t.Fatalf("clear should isolate witness, got %v", ws)
	}
	external := []byte("alice ALL=(ALL) NOPASSWD:/usr/bin/id\n")
	if err := e.acc.SeedSudoers("alice", external); err != nil {
		t.Fatal(err)
	}
	e.recover(t)
	e.mustContent(t, "alice", external, "recover overwrote external grant")
	if ws := e.witnesses(t); len(ws) != 0 {
		t.Fatalf("witness left after recover: %v", ws)
	}
}

func TestSudoersCommitCleansWitnessOfEveryStep(t *testing.T) {
	ctx := context.Background()
	e := newSudoersEnv(t)
	e.acc.AddUser("bob")
	for _, drop := range []string{"alice", "bob"} {
		if err := e.acc.SeedSudoers(drop, []byte(drop+" ALL=(ALL) NOPASSWD:ALL\n")); err != nil {
			t.Fatal(err)
		}
	}
	op := e.begin(t)
	for _, user := range []string{"alice", "bob"} {
		step := sudoersStep("", false, 0)
		step.Target = user
		if _, err := e.h.Run(ctx, op, step); err != nil {
			t.Fatal(err)
		}
	}
	if ws := e.witnesses(t); len(ws) != 2 {
		t.Fatalf("want two witnesses, got %v", ws)
	}
	if err := op.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if ws := e.witnesses(t); len(ws) != 0 {
		t.Fatalf("commit left witnesses: %v", ws)
	}
}
