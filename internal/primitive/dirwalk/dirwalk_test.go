package dirwalk

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestWalkSurfacesUnreadableSubdirAndMarksIncomplete(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses chmod 0000 directory permissions")
	}
	root := t.TempDir()
	goodDir := filepath.Join(root, "good")
	badDir := filepath.Join(root, "secret")
	if err := os.Mkdir(goodDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goodDir, "ok.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "hidden.txt"), []byte("no"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(badDir, 0o755) })

	seen := map[string]bool{}
	complete, err := Walk(context.Background(), root, Limits{}, nil, func(e Entry) error {
		seen[filepath.Base(e.Path)] = true
		return nil
	})
	if err == nil {
		t.Fatal("expected error when subdirectory is unreadable, got nil")
	}
	if complete {
		t.Fatal("expected complete=false when subdirectory read fails")
	}
	if !seen["ok.txt"] {
		t.Fatalf("walk should still visit readable sibling entries; seen=%v", seen)
	}
}
