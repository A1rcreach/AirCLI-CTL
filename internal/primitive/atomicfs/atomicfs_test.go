package atomicfs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteAndCopyFile(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "a.txt")
	if err := WriteFile(dst, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(dst)
	if err != nil || string(b) != "hello" {
		t.Fatalf("read back: %q %v", b, err)
	}
	dst2 := filepath.Join(dir, "b.txt")
	if err := CopyFile(dst, dst2, 0o600); err != nil {
		t.Fatal(err)
	}
	b2, err := os.ReadFile(dst2)
	if err != nil || string(b2) != "hello" {
		t.Fatalf("copy back: %q %v", b2, err)
	}
}

func TestCheckNoCollisionSymlinkAndHardlink(t *testing.T) {
	dir := t.TempDir()
	realFile := filepath.Join(dir, "ctl.db")
	if err := os.WriteFile(realFile, []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	sym := filepath.Join(dir, "master.key")
	if err := os.Symlink(realFile, sym); err != nil {
		t.Fatal(err)
	}
	if err := CheckNoCollision(realFile, sym); err == nil {
		t.Fatal("expected symlink collision error")
	}
	hard := filepath.Join(dir, "master.hard")
	if err := os.Link(realFile, hard); err != nil {
		t.Fatal(err)
	}
	if err := CheckNoCollision(realFile, hard); err == nil {
		t.Fatal("expected hardlink collision error")
	}
	other := filepath.Join(dir, "distinct.key")
	if err := CheckNoCollision(realFile, other); err != nil {
		t.Fatalf("distinct paths should not collide: %v", err)
	}
}

func TestFileSlotAndCeremony(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "carrier.txt")
	compensated := false
	res, err := (Ceremony[*FileSlot, string]{
		Stage: func(context.Context) (*FileSlot, error) {
			return ReserveSlot(target, 0o600)
		},
		Verify: func(context.Context, *FileSlot) error {
			return errors.New("verify failed")
		},
		Commit: func(context.Context, *FileSlot) (string, error) {
			return "unreachable", nil
		},
		Compensate: func(_ context.Context, s *FileSlot, _ error) error {
			compensated = true
			return s.Abort()
		},
	}).Run(context.Background())
	if err == nil || res != "" || !compensated {
		t.Fatalf("expected verify failure + compensation, got res=%q err=%v comp=%v", res, err, compensated)
	}
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target should not exist after aborted ceremony: %v", err)
	}

	res, err = (Ceremony[*FileSlot, string]{
		Stage: func(context.Context) (*FileSlot, error) {
			return ReserveSlot(target, 0o600)
		},
		Commit: func(_ context.Context, s *FileSlot) (string, error) {
			return "ok", s.Commit([]byte("secret-carrier\n"))
		},
	}).Run(context.Background())
	if err != nil || res != "ok" {
		t.Fatalf("ceremony commit failed: res=%q err=%v", res, err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "secret-carrier\n" {
		t.Fatalf("unexpected target content: %q err=%v", got, err)
	}
}

func TestStageDirSwap(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "site")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "old.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := NewStageDir(parent, ".site-stage-*", 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st.Path(), "new.txt"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := st.SwapDir(target); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(target, "old.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old.txt should be gone: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(target, "new.txt")); err != nil || string(b) != "new" {
		t.Fatalf("new.txt mismatch: %q %v", b, err)
	}
}

func TestSwapDirAtomicExchangeAndDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "active")

	// 1. Publish when target does not exist.
	sd1, err := NewStageDir(dir, "stage1-", 0o700)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sd1.Path(), "v.txt"), []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sd1.SwapDir(target); err != nil {
		t.Fatalf("first SwapDir: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(target, "v.txt")); err != nil || string(b) != "first" {
		t.Fatalf("first read = %q %v", string(b), err)
	}

	// 2. Replace existing directory via RENAME_EXCHANGE.
	sd2, err := NewStageDir(dir, "stage2-", 0o700)
	if err != nil {
		t.Fatal(err)
	}
	stage2Path := sd2.Path()
	if err := os.WriteFile(filepath.Join(stage2Path, "v.txt"), []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sd2.SwapDir(target); err != nil {
		t.Fatalf("second SwapDir: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(target, "v.txt")); err != nil || string(b) != "second" {
		t.Fatalf("second read = %q %v", string(b), err)
	}
	if _, err := os.Lstat(stage2Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("swapped-out old dir at %s should be removed, err=%v", stage2Path, err)
	}

	// 3. Replace a dangling symlink (os.Lstat detects it, RENAME_EXCHANGE replaces it cleanly).
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "does-not-exist"), dangling); err != nil {
		t.Fatal(err)
	}
	sd3, err := NewStageDir(dir, "stage3-", 0o700)
	if err != nil {
		t.Fatal(err)
	}
	stage3Path := sd3.Path()
	if err := os.WriteFile(filepath.Join(stage3Path, "ok.txt"), []byte("real"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sd3.SwapDir(dangling); err != nil {
		t.Fatalf("SwapDir over dangling symlink: %v", err)
	}
	fi, err := os.Lstat(dangling)
	if err != nil || !fi.IsDir() {
		t.Fatalf("expected real directory at %s, fi=%v err=%v", dangling, fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(dangling, "ok.txt")); err != nil || string(b) != "real" {
		t.Fatalf("ok.txt = %q %v", string(b), err)
	}
	if _, err := os.Lstat(stage3Path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("swapped-out symlink at %s should be removed, err=%v", stage3Path, err)
	}
}

func TestSwapDirReportsSwappedOutCleanupFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory write permissions")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "active")
	if err := os.MkdirAll(filepath.Join(target, "locked"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "locked", "old.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Make the old tree refuse unlinking so removing the swapped-out entry fails.
	if err := os.Chmod(filepath.Join(target, "locked"), 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(target, "locked"), 0o755) })

	st, err := NewStageDir(dir, "stage-", 0o755)
	if err != nil {
		t.Fatal(err)
	}
	stagePath := st.Path()
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(stagePath, "locked"), 0o755) })
	if err := os.WriteFile(filepath.Join(stagePath, "new.txt"), []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = st.SwapDir(target)
	if err == nil {
		t.Fatal("SwapDir swallowed the failure to remove the swapped-out old directory")
	}
	if b, rerr := os.ReadFile(filepath.Join(target, "new.txt")); rerr != nil || string(b) != "new" {
		t.Fatalf("new content should be live after exchange: %q %v", b, rerr)
	}
}

func TestSwapDirPublishesNewTargetAndLeavesNoStage(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "fresh")
	st, err := NewStageDir(dir, "stage-", 0o755)
	if err != nil {
		t.Fatal(err)
	}
	stagePath := st.Path()
	if err := os.WriteFile(filepath.Join(stagePath, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := st.SwapDir(target); err != nil {
		t.Fatalf("SwapDir onto missing target: %v", err)
	}
	if _, err := os.Lstat(stagePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stage path should be gone, err=%v", err)
	}
	if err := st.SwapDir(filepath.Join(dir, "again")); err == nil {
		t.Fatal("SwapDir after publish should fail")
	}
	// An empty pre-existing directory is replaced, not silently kept.
	empty := filepath.Join(dir, "empty")
	if err := os.Mkdir(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	st2, err := NewStageDir(dir, "stage-", 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(st2.Path(), "b.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := st2.SwapDir(empty); err != nil {
		t.Fatalf("SwapDir onto empty dir: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(empty, "b.txt")); err != nil || string(b) != "b" {
		t.Fatalf("empty dir not replaced: %q %v", b, err)
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "stage-") {
			t.Fatalf("leftover stage dir %s", e.Name())
		}
	}
}
