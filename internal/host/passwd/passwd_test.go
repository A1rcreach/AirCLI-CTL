package passwd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

func TestParse(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "passwd"), []byte("root:x:0:0:root:/root:/bin/bash\n# c\nops:x:1000:1000::/home/ops:/usr/sbin/nologin\nbad:line\nbob:x:1001:1001:Bob:/home/bob:/bin/bash\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "group"), []byte("root:x:0:\nsudo:x:27:bob\nops:x:1000:\nbob:x:1001:\nteam:x:2000:ops,bob\n"), 0o644)
	s := &System{Etc: dir}
	u, err := s.User("bob")
	if err != nil || u.UID != 1001 || u.Home != "/home/bob" || u.Shell != "/bin/bash" {
		t.Fatalf("%+v %v", u, err)
	}
	if _, err := s.User("bad"); err == nil {
		t.Fatal("malformed line parsed")
	}
	if u, err := s.UserByUID(1000); err != nil || u.Name != "ops" {
		t.Fatalf("%+v %v", u, err)
	}
	gs, err := s.GroupsOf("bob")
	if err != nil || !reflect.DeepEqual(gs, []string{"bob", "sudo", "team"}) {
		t.Fatalf("%v %v", gs, err)
	}
	if got := s.SudoersPath("bob"); got != filepath.Join(dir, "sudoers.d", "airctl-bob") {
		t.Fatal(got)
	}
}

const tokAlice = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func TestSudoersCASConflictAndClear(t *testing.T) {
	dir := t.TempDir()
	sudoersDir := filepath.Join(dir, "sudoers.d")
	if err := os.MkdirAll(sudoersDir, 0o755); err != nil {
		t.Fatal(err)
	}
	s := &System{Etc: dir}

	// Absent initially.
	snap, err := s.CaptureSudoers("alice")
	if err != nil || snap.Present {
		t.Fatalf("expected absent snapshot, got %+v err=%v", snap, err)
	}

	// Seed a drop-in directly on disk.
	orig := []byte("alice ALL=(ALL) NOPASSWD:ALL\n")
	if err := os.WriteFile(s.SudoersPath("alice"), orig, 0o440); err != nil {
		t.Fatal(err)
	}
	snap, err = s.CaptureSudoers("alice")
	if err != nil || !snap.Present || string(snap.Content) != string(orig) {
		t.Fatalf("capture failed: %+v err=%v", snap, err)
	}

	// ReplaceSudoersIfMatch with stale expectation returns fault.Conflict without touching disk.
	err = s.ReplaceSudoersIfMatch(context.Background(), "alice", spi.SudoersExpect{Present: false}, []byte("other\n"), nil, func() (int64, error) { return 1, nil })
	if !errors.Is(err, fault.Conflict) {
		t.Fatalf("expected fault.Conflict, got %v", err)
	}
	got, err := os.ReadFile(s.SudoersPath("alice"))
	if err != nil || string(got) != string(orig) {
		t.Fatalf("disk modified on conflict: got=%q err=%v", got, err)
	}

	// ClearSudoersIfMatch with wrong SHA returns fault.Conflict.
	err = s.ClearSudoersIfMatch("alice", spi.SudoersExpect{Present: true, SHA256: "wrong"}, tokAlice)
	if !errors.Is(err, fault.Conflict) {
		t.Fatalf("expected fault.Conflict on clear mismatch, got %v", err)
	}

	// ClearSudoersIfMatch with matching SHA removes the file.
	if err := s.ClearSudoersIfMatch("alice", spi.SudoersExpect{Present: true, SHA256: sha256hex.Sum(orig)}, tokAlice); err != nil {
		t.Fatalf("clear with matching SHA failed: %v", err)
	}
	if _, err := os.Stat(s.SudoersPath("alice")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected drop-in removed, stat err=%v", err)
	}
}

func TestSudoersWitnessLifecycle(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sudoers.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &System{Etc: dir}
	orig := []byte("alice ALL=(ALL) NOPASSWD:ALL\n")
	if err := os.WriteFile(s.SudoersPath("alice"), orig, 0o440); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearSudoersIfMatch("alice", spi.SudoersExpect{Present: true, SHA256: sha256hex.Sum(orig)}, tokAlice); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.SudoersPath("alice")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("live file should be isolated: %v", err)
	}
	ws, err := s.ListSudoersWitnesses()
	if err != nil || len(ws) != 1 || ws[0].Name != "alice" || ws[0].Token != tokAlice {
		t.Fatalf("witness list: %+v %v", ws, err)
	}
	now := func() (int64, error) { return 100, nil }
	before := spi.SudoersSnapshot{Present: true, Content: orig, Mode: 0o440, UID: os.Getuid(), GID: os.Getgid()}
	if err := s.RevertSudoers("alice", tokAlice, before, func([]byte, int64) bool { return true }, false, "", 0, now); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(s.SudoersPath("alice"))
	if err != nil || string(got) != string(orig) {
		t.Fatalf("restore from witness: %q %v", got, err)
	}
	ws, err = s.ListSudoersWitnesses()
	if err != nil || len(ws) != 0 {
		t.Fatalf("witness should be removed: %+v %v", ws, err)
	}

	// No witness: clear revert must not recreate a deleted grant.
	if err := os.Remove(s.SudoersPath("alice")); err != nil {
		t.Fatal(err)
	}
	if err := s.RevertSudoers("alice", tokAlice, before, func([]byte, int64) bool { return true }, false, "", 0, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.SudoersPath("alice")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("revert without witness recreated grant: %v", err)
	}
}

func TestSudoersWitnessRejectsBadIDs(t *testing.T) {
	s := &System{Etc: t.TempDir()}
	for _, tc := range [][2]string{{"../x", tokAlice}, {"alice", "short"}, {"al.ice", tokAlice}, {"alice", tokAlice + "/"}} {
		if err := s.ClearSudoersIfMatch(tc[0], spi.SudoersExpect{}, tc[1]); err == nil {
			t.Fatalf("accepted bad id %q %q", tc[0], tc[1])
		}
		if err := s.RemoveSudoersWitness(tc[0], tc[1]); err == nil {
			t.Fatalf("remove accepted bad id %q %q", tc[0], tc[1])
		}
	}
}

func TestParseSudoersWitnessFile(t *testing.T) {
	name, tok, ok := ParseSudoersWitnessFile(".airctl-undo-jit-alice-" + tokAlice)
	if !ok || name != "jit-alice" || tok != tokAlice {
		t.Fatalf("parse: %q %q %v", name, tok, ok)
	}
	for _, bad := range []string{"airctl-alice", ".airctl-undo-alice-short", ".airctl-undo-../x-" + tokAlice, ".airctl-undo--" + tokAlice} {
		if _, _, ok := ParseSudoersWitnessFile(bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestSudoersRevertSweptRestoreDestroysWitness(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sudoers.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &System{Etc: dir}
	before := []byte("alice ALL=(ALL) NOPASSWD:/usr/bin/id\n")
	after := []byte("# airctl-op: " + tokAlice + "\n# airctl-jit-expires-at: 50\nalice ALL=(ALL) NOPASSWD:ALL\n")
	if err := os.WriteFile(s.SudoersPath("jit-alice"), after, 0o440); err != nil {
		t.Fatal(err)
	}
	// Simulate the expiry sweep isolating the expired after-state.
	if err := os.Rename(s.SudoersPath("jit-alice"), s.sudoersWitnessPath("jit-alice", tokAlice)); err != nil {
		t.Fatal(err)
	}
	now := func() (int64, error) { return 100, nil }
	snap := spi.SudoersSnapshot{Present: true, Content: before, Mode: 0o400, UID: os.Getuid(), GID: os.Getgid()}
	revert := func() {
		t.Helper()
		if err := s.RevertSudoers("jit-alice", tokAlice, snap, func([]byte, int64) bool { return true }, true, sha256hex.Sum(after), 50, now); err != nil {
			t.Fatal(err)
		}
	}
	revert()
	got, err := os.ReadFile(s.SudoersPath("jit-alice"))
	if err != nil || string(got) != string(before) {
		t.Fatalf("swept restore: %q %v", got, err)
	}
	fi, err := os.Stat(s.SudoersPath("jit-alice"))
	if err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("mode: %v %v", fi.Mode(), err)
	}
	if ws, err := s.ListSudoersWitnesses(); err != nil || len(ws) != 0 {
		t.Fatalf("witness left after swept restore: %+v %v", ws, err)
	}
	if err := os.Remove(s.SudoersPath("jit-alice")); err != nil {
		t.Fatal(err)
	}
	revert()
	if _, err := os.Stat(s.SudoersPath("jit-alice")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("revert resurrected before deleted after restore: %v", err)
	}

	// Intermediate crash state: witness already holds before, live absent.
	if err := os.WriteFile(s.sudoersWitnessPath("jit-alice", tokAlice), before, 0o400); err != nil {
		t.Fatal(err)
	}
	revert()
	got, err = os.ReadFile(s.SudoersPath("jit-alice"))
	if err != nil || string(got) != string(before) {
		t.Fatalf("resume from witness holding before: %q %v", got, err)
	}
	if ws, err := s.ListSudoersWitnesses(); err != nil || len(ws) != 0 {
		t.Fatalf("witness left after resume: %+v %v", ws, err)
	}
}

func TestSudoersClearRevertRenamesWitnessKeepingMode(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sudoers.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	s := &System{Etc: dir}
	orig := []byte("alice ALL=(ALL) NOPASSWD:ALL\n")
	if err := os.WriteFile(s.SudoersPath("alice"), orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(s.SudoersPath("alice"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearSudoersIfMatch("alice", spi.SudoersExpect{Present: true, SHA256: sha256hex.Sum(orig)}, tokAlice); err != nil {
		t.Fatal(err)
	}
	now := func() (int64, error) { return 100, nil }
	// Snapshot mode deliberately differs: rename must keep the witness's own mode.
	before := spi.SudoersSnapshot{Present: true, Content: orig, Mode: 0o440, UID: os.Getuid(), GID: os.Getgid()}
	if err := s.RevertSudoers("alice", tokAlice, before, func([]byte, int64) bool { return true }, false, "", 0, now); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(s.SudoersPath("alice"))
	if err != nil || string(got) != string(orig) {
		t.Fatalf("clear restore: %q %v", got, err)
	}
	fi, err := os.Stat(s.SudoersPath("alice"))
	if err != nil || fi.Mode().Perm() != 0o400 {
		t.Fatalf("rename should keep original mode 0400: %v %v", fi.Mode(), err)
	}
	if ws, err := s.ListSudoersWitnesses(); err != nil || len(ws) != 0 {
		t.Fatalf("witness left after clear restore: %+v %v", ws, err)
	}
	if err := os.Remove(s.SudoersPath("alice")); err != nil {
		t.Fatal(err)
	}
	if err := s.RevertSudoers("alice", tokAlice, before, func([]byte, int64) bool { return true }, false, "", 0, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.SudoersPath("alice")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("clear revert resurrected deleted grant: %v", err)
	}
}

func TestRevertSudoersMatchedRestoreWithWitness(t *testing.T) {
	dir := t.TempDir()
	sudoersDir := filepath.Join(dir, "sudoers.d")
	if err := os.MkdirAll(sudoersDir, 0o755); err != nil {
		t.Fatal(err)
	}
	s := &System{Etc: dir}
	beforeContent := []byte("alice ALL=(ALL) NOPASSWD:/usr/bin/id\n")
	afterContent := []byte("alice ALL=(ALL) NOPASSWD:ALL\n")
	if err := os.WriteFile(s.SudoersPath("alice"), afterContent, 0o440); err != nil {
		t.Fatal(err)
	}
	// Seed a witness file for tokAlice alongside the live matched drop-in.
	if err := os.WriteFile(s.sudoersWitnessPath("alice", tokAlice), afterContent, 0o440); err != nil {
		t.Fatal(err)
	}
	before := spi.SudoersSnapshot{
		Present: true,
		Content: beforeContent,
		Mode:    0o440,
		UID:     os.Getuid(),
		GID:     os.Getgid(),
	}
	now := func() (int64, error) { return 200, nil }
	err := s.RevertSudoers("alice", tokAlice, before, func([]byte, int64) bool { return true }, true, sha256hex.Sum(afterContent), 0, now)
	if err != nil {
		t.Fatalf("RevertSudoers(matched+restore+witness): %v", err)
	}
	got, err := os.ReadFile(s.SudoersPath("alice"))
	if err != nil || string(got) != string(beforeContent) {
		t.Fatalf("live drop-in = %q (err=%v), want %q", got, err, beforeContent)
	}
	if ws, err := s.ListSudoersWitnesses(); err != nil || len(ws) != 0 {
		t.Fatalf("witness must be atomically consumed on matched+restore+witness, got %+v err=%v", ws, err)
	}
}

func TestRevertSudoersClearWithExpiredBefore(t *testing.T) {
	dir := t.TempDir()
	sudoersDir := filepath.Join(dir, "sudoers.d")
	if err := os.MkdirAll(sudoersDir, 0o755); err != nil {
		t.Fatal(err)
	}
	s := &System{Etc: dir}
	orig := []byte("alice ALL=(ALL) NOPASSWD:ALL\n")
	if err := os.WriteFile(s.SudoersPath("alice"), orig, 0o440); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearSudoersIfMatch("alice", spi.SudoersExpect{Present: true, SHA256: sha256hex.Sum(orig)}, tokAlice); err != nil {
		t.Fatal(err)
	}
	before := spi.SudoersSnapshot{
		Present: true,
		Content: orig,
		Mode:    0o440,
		UID:     os.Getuid(),
		GID:     os.Getgid(),
	}
	now := func() (int64, error) { return 500, nil }
	// shouldRestoreBefore returns false -> before has expired, must NOT resurrect live drop-in and MUST remove witness.
	if err := s.RevertSudoers("alice", tokAlice, before, func([]byte, int64) bool { return false }, false, "", 0, now); err != nil {
		t.Fatalf("RevertSudoers(clear+expired before): %v", err)
	}
	if _, err := os.Lstat(s.SudoersPath("alice")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired before must not be resurrected, lstat err=%v", err)
	}
	if ws, err := s.ListSudoersWitnesses(); err != nil || len(ws) != 0 {
		t.Fatalf("witness must be removed when clear reverts expired before, got %+v err=%v", ws, err)
	}
}
