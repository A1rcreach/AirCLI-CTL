package treewatch

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func TestWatchShallow(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "server"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch, err := Watcher{}.Watch(ctx, root, 2)
	if err != nil {
		t.Fatal(err)
	}
	expect := func(p string) {
		t.Helper()
		timeout := time.After(2 * time.Second)
		for {
			select {
			case e := <-ch:
				if e.Path == p {
					return
				}
			case <-timeout:
				t.Fatalf("no event for %s", p)
			}
		}
	}
	_ = os.Mkdir(filepath.Join(root, "server", "a"), 0o755)
	expect(filepath.Join(root, "server", "a"))
	_ = os.Mkdir(filepath.Join(root, "workspace"), 0o755)
	expect(filepath.Join(root, "workspace"))
	time.Sleep(50 * time.Millisecond) // the new kind directory is armed on its create event
	_ = os.Mkdir(filepath.Join(root, "workspace", "c"), 0o755)
	expect(filepath.Join(root, "workspace", "c"))
	_ = os.WriteFile(filepath.Join(root, "server", "a", "deep"), nil, 0o644) // depth 3: not watched
	_ = os.Chmod(filepath.Join(root, "server", "a"), 0o700)
	expect(filepath.Join(root, "server", "a"))
	cancel()
	for range ch {
	}
	_ = port.TreeOverflow
}
