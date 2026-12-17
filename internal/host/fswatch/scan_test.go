package fswatch

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

func TestScannerNeverFollowsLinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "server", "a", "data", "deep"), 0o755))
	must(os.WriteFile(filepath.Join(root, "stray.txt"), nil, 0o644))
	must(os.WriteFile(filepath.Join(outside, "secret"), nil, 0o600))
	must(os.MkdirAll(filepath.Join(outside, "dir"), 0o755))
	must(os.WriteFile(filepath.Join(outside, "dir", "inner"), nil, 0o600))
	must(os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "server", "a", "link")))
	must(os.Symlink(filepath.Join(outside, "dir"), filepath.Join(root, "server", "a", "dirlink")))
	must(os.WriteFile(filepath.Join(root, "server", "a", "data", "w"), nil, 0o666))
	must(os.Chmod(filepath.Join(root, "server", "a", "data", "w"), 0o666))

	s := Scanner{}
	items, err := s.Items(context.Background(), root, 2)
	must(err)
	got := map[string]bool{}
	for _, it := range items {
		got[it.Path] = true
	}
	if !got[filepath.Join(root, "server", "a")] || !got[filepath.Join(root, "stray.txt")] || !got[filepath.Join(root, "server")] || got[filepath.Join(root, "server", "a", "data")] {
		t.Fatalf("items %+v", items)
	}
	if _, err := s.Items(context.Background(), filepath.Join(root, "absent"), 1); !errors.Is(err, fault.NotFound) {
		t.Fatalf("absent dir: %v", err)
	}
	seen := map[string]spi.Entry{}
	complete, err := s.Walk(context.Background(), filepath.Join(root, "server", "a"), spi.ScanLimits{MaxDepth: 8, MaxEntries: 100}, nil, func(e spi.Entry) error {
		seen[e.Path] = e
		return nil
	})
	must(err)
	if !complete {
		t.Fatal("incomplete")
	}
	l := seen[filepath.Join(root, "server", "a", "dirlink")]
	if l.Type != spi.EntryLink || l.LinkTarget != filepath.Join(outside, "dir") {
		t.Fatalf("dirlink %+v", l)
	}
	for p := range seen {
		if filepath.Base(p) == "inner" {
			t.Fatal("walk followed a directory symlink")
		}
	}
	if seen[filepath.Join(root, "server", "a", "data", "w")].Mode != 0o666 {
		t.Fatal("mode")
	}
	n := 0
	complete, _ = s.Walk(context.Background(), filepath.Join(root, "server", "a"), spi.ScanLimits{MaxDepth: 1}, nil, func(spi.Entry) error { n++; return nil })
	if complete {
		t.Fatal("depth limit not reported")
	}
	if _, err := s.Lstat(filepath.Join(root, "nope")); err != fault.NotFound {
		t.Fatalf("lstat missing: %v", err)
	}
}
