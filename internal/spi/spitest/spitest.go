// Package spitest is the SPI's contract: suites every implementation of an
// interface passes, the default ones (internal/host/*) and the test
// doubles (internal/testkit/hostfake) alike, so a test that runs on the
// fake means the same on the machine.
package spitest

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Owner is the account files are written as (the test's own when it does
// not run as root).
type Owner struct{ UID, GID int }

func must(t *testing.T, what string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

// Disk is what a suite needs to set up and inspect the machine around the
// implementation under test, without going through it.
type Disk interface {
	Mkdir(abs string) error
	Write(abs string, data []byte, mode uint32) error
	Read(abs string) ([]byte, error)
	Exists(abs string) bool
}

// FilesDisk is a Disk over an spi.Files.
func FilesDisk(f spi.Files, o Owner) Disk { return filesDisk{f, o} }

type filesDisk struct {
	f spi.Files
	o Owner
}

func (d filesDisk) Mkdir(abs string) error { return d.f.EnsureDir(abs, 0o755, d.o.UID, d.o.GID) }
func (d filesDisk) Write(abs string, data []byte, mode uint32) error {
	return d.f.WriteFile(abs, data, mode, d.o.UID, d.o.GID)
}
func (d filesDisk) Read(abs string) ([]byte, error) {
	b, _, err := d.f.ReadFile(abs, 1<<20)
	return b, err
}
func (d filesDisk) Exists(abs string) bool {
	ok, err := d.f.Exists(abs)
	return err == nil && ok
}

// Files checks f below root (an empty directory f may change).
func Files(t *testing.T, f spi.Files, root string, o Owner) {
	dir := path.Join(root, "d")
	must(t, "EnsureDir", f.EnsureDir(dir, 0o750, o.UID, o.GID))
	if st, err := f.Stat(dir); err != nil || !st.IsDir || st.Mode&0o777 != 0o750 {
		t.Fatalf("Stat dir: %+v %v", st, err)
	}
	file := path.Join(dir, "f")
	must(t, "WriteFile", f.WriteFile(file, []byte("abc"), 0o640, o.UID, o.GID))
	b, st, err := f.ReadFile(file, 1<<10)
	if err != nil || string(b) != "abc" || st.Mode&0o777 != 0o640 || st.Size != 3 || st.IsDir {
		t.Fatalf("ReadFile: %q %+v %v", b, st, err)
	}
	if err := f.CreateExcl(file, []byte("x"), 0o600, o.UID, o.GID); err == nil {
		t.Fatal("CreateExcl replaced an existing file")
	}
	if names, err := f.List(dir); err != nil || !slices.Equal(names, []string{"f"}) {
		t.Fatalf("List: %v %v", names, err)
	}
	moved := path.Join(dir, "g")
	must(t, "Rename", f.Rename(file, moved))
	if ok, err := f.Exists(file); err != nil || ok {
		t.Fatalf("Exists after Rename: %v %v", ok, err)
	}
	link := path.Join(dir, "l")
	must(t, "Symlink", f.Symlink("/nowhere/target", link))
	if _, _, err := f.ReadFile(path.Join(dir, "missing"), 1<<10); err == nil {
		t.Fatal("ReadFile of a missing file succeeded")
	}
	// Concurrent CreateExcl atomicity: exactly one goroutine wins, all others get fs.ErrExist.
	{
		const workers = 16
		racePath := path.Join(dir, "excl-race")
		start := make(chan struct{})
		var won, existed atomic.Int32
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				err := f.CreateExcl(racePath, []byte("winner"), 0o600, o.UID, o.GID)
				switch {
				case err == nil:
					won.Add(1)
				case errors.Is(err, fs.ErrExist):
					existed.Add(1)
				default:
					t.Errorf("CreateExcl unexpected error: %v", err)
				}
			}()
		}
		close(start)
		wg.Wait()
		if won.Load() != 1 || existed.Load() != workers-1 {
			t.Fatalf("concurrent CreateExcl: won=%d existed=%d, want 1 and %d", won.Load(), existed.Load(), workers-1)
		}
		must(t, "Remove excl-race", f.Remove(racePath))
	}
	// Concurrent OpenCreate atomicity: exactly one goroutine wins, all others get fs.ErrExist.
	{
		const workers = 16
		racePath := path.Join(dir, "opencreate-race")
		start := make(chan struct{})
		var won, existed atomic.Int32
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				wc, err := f.OpenCreate(racePath, 0o600, o.UID, o.GID)
				switch {
				case err == nil:
					won.Add(1)
					if _, werr := wc.Write([]byte("ok")); werr != nil {
						t.Errorf("OpenCreate Write: %v", werr)
					}
					if cerr := wc.Close(); cerr != nil {
						t.Errorf("OpenCreate Close: %v", cerr)
					}
				case errors.Is(err, fs.ErrExist):
					existed.Add(1)
				default:
					t.Errorf("OpenCreate unexpected error: %v", err)
				}
			}()
		}
		close(start)
		wg.Wait()
		if won.Load() != 1 || existed.Load() != workers-1 {
			t.Fatalf("concurrent OpenCreate: won=%d existed=%d, want 1 and %d", won.Load(), existed.Load(), workers-1)
		}
		got, _, rerr := f.ReadFile(racePath, 1<<10)
		if rerr != nil || string(got) != "ok" {
			t.Fatalf("ReadFile after OpenCreate = (%q, %v), want (%q, nil)", got, rerr, "ok")
		}
		must(t, "Remove opencreate-race", f.Remove(racePath))
	}
	must(t, "Remove", f.Remove(moved))
	must(t, "Remove link", f.Remove(link))
	must(t, "RemoveEmptyDir", f.RemoveEmptyDir(dir))
	if ok, err := f.Exists(dir); err != nil || ok {
		t.Fatalf("Exists after RemoveEmptyDir: %v %v", ok, err)
	}
}

// UnitFiles checks u, whose unit directory is empty; files reads it.
func UnitFiles(t *testing.T, u spi.UnitFiles, disk Disk) {
	const unit = "spitest.service"
	dropIn := []byte("[Service]\nEnvironment=A=1\n")
	if !strings.HasSuffix(u.DropInPath(unit), "/"+unit+".d/50-airctl.conf") || path.Dir(path.Dir(u.DropInPath(unit))) != u.Dir() {
		t.Fatalf("DropInPath %s in %s", u.DropInPath(unit), u.Dir())
	}
	if _, _, err := u.Read(unit); !errors.Is(err, fault.NotFound) {
		t.Fatalf("Read before Write: %v", err)
	}
	must(t, "Write", u.Write(unit, dropIn, true))
	if b, _, err := u.Read(unit); err != nil || string(b) != string(dropIn) {
		t.Fatalf("Read: %q %v", b, err)
	}
	frag := path.Join(u.Dir(), unit)
	if !disk.Exists(frag) {
		t.Fatal("no base unit after Write with base")
	}
	must(t, "Remove", u.Remove(unit))
	for _, p := range []string{frag, path.Dir(u.DropInPath(unit))} {
		if disk.Exists(p) {
			t.Fatalf("%s left after Remove", p)
		}
	}
	// a unit file of the administrator's is kept: base writes nothing
	// over it and Remove leaves it
	must(t, "admin unit", disk.Write(frag, []byte("[Service]\nExecStart=/bin/true\n"), 0o644))
	must(t, "Write over admin unit", u.Write(unit, dropIn, true))
	if b, err := disk.Read(frag); err != nil || !strings.Contains(string(b), "ExecStart=/bin/true") {
		t.Fatalf("admin unit replaced: %q %v", b, err)
	}
	must(t, "Remove", u.Remove(unit))
	if !disk.Exists(frag) {
		t.Fatal("admin unit removed")
	}
}

// TreeScanner checks s on a tree it writes below root through disk.
func TreeScanner(t *testing.T, s spi.TreeScanner, disk Disk, root string) {
	for _, d := range []string{"services", "services/a", "services/a/data"} {
		must(t, "Mkdir "+d, disk.Mkdir(path.Join(root, d)))
	}
	must(t, "Write", disk.Write(path.Join(root, "services/a/data/f"), []byte("x"), 0o644))
	must(t, "Write", disk.Write(path.Join(root, "stray"), []byte("x"), 0o600))
	items, err := s.Items(context.Background(), root, 2)
	must(t, "Items", err)
	got := map[string]spi.TreeItem{}
	for _, it := range items {
		got[it.Path] = it
	}
	if a, ok := got[path.Join(root, "services/a")]; !ok || a.Rel != "services/a" || a.Name != "a" || !a.IsDir {
		t.Fatalf("Items: %+v", items)
	}
	if st, ok := got[path.Join(root, "stray")]; !ok || st.Rel != "stray" || st.IsDir || st.Mode != 0o600 {
		t.Fatalf("Items: %+v", items)
	}
	if _, ok := got[path.Join(root, "services/a/data")]; ok {
		t.Fatalf("Items went below its depth: %+v", items)
	}
	if _, err := s.Items(context.Background(), path.Join(root, "absent"), 1); !errors.Is(err, fault.NotFound) {
		t.Fatalf("Items of an absent directory: %v", err)
	}
	seen := map[string]spi.EntryType{}
	complete, err := s.Walk(context.Background(), path.Join(root, "services/a"), spi.ScanLimits{MaxDepth: 8, MaxEntries: 100}, nil, func(e spi.Entry) error {
		seen[e.Path] = e.Type
		return nil
	})
	if err != nil || !complete || seen[path.Join(root, "services/a/data")] != spi.EntryDir || seen[path.Join(root, "services/a/data/f")] != spi.EntryFile {
		t.Fatalf("Walk: %v %v %v", seen, complete, err)
	}
	if _, err := s.Lstat(path.Join(root, "missing")); !errors.Is(err, fault.NotFound) {
		t.Fatalf("Lstat of a missing path: %v", err)
	}
}
