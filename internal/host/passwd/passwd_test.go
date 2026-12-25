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
	err = s.ReplaceSudoersIfMatch(context.Background(), "alice", spi.SudoersExpect{Present: false}, true, []byte("other\n"))
	if !errors.Is(err, fault.Conflict) {
		t.Fatalf("expected fault.Conflict, got %v", err)
	}
	got, err := os.ReadFile(s.SudoersPath("alice"))
	if err != nil || string(got) != string(orig) {
		t.Fatalf("disk modified on conflict: got=%q err=%v", got, err)
	}

	// ClearSudoersIfMatch with wrong SHA returns fault.Conflict.
	err = s.ClearSudoersIfMatch("alice", spi.SudoersExpect{Present: true, SHA256: "wrong"})
	if !errors.Is(err, fault.Conflict) {
		t.Fatalf("expected fault.Conflict on clear mismatch, got %v", err)
	}

	// ClearSudoersIfMatch with matching SHA removes the file.
	if err := s.ClearSudoersIfMatch("alice", spi.SudoersExpect{Present: true, SHA256: sha256hex.Sum(orig)}); err != nil {
		t.Fatalf("clear with matching SHA failed: %v", err)
	}
	if _, err := os.Stat(s.SudoersPath("alice")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected drop-in removed, stat err=%v", err)
	}
}
