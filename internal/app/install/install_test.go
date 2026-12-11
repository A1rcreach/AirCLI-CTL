package install

import (
	"bytes"
	"context"
	"path"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakes"
)

type snaps struct {
	taken    []string
	restored []string
	m        *port.Manifest
}

func (s *snaps) Take(v string, now time.Time, files, dirs []string, _ []port.UnitState) (*port.Manifest, error) {
	s.taken = append(append(s.taken, files...), dirs...)
	s.m = &port.Manifest{ID: "s1", Version: v, CreatedAt: now}
	for _, p := range append(files, dirs...) {
		s.m.Entries = append(s.m.Entries, port.SnapshotEntry{Path: p, Kind: port.SnapAbsent})
	}
	return s.m, nil
}
func (s *snaps) Load(string) (*port.Manifest, error) { return s.m, nil }
func (s *snaps) Restore(_ *port.Manifest, e port.SnapshotEntry) error {
	s.restored = append(s.restored, e.Path)
	return nil
}
func (s *snaps) Retire(string) error     { return nil }
func (s *snaps) List() ([]string, error) { return []string{"s1"}, nil }

func TestInstallLayoutAndRollback(t *testing.T) {
	cfg := DefaultConfig()
	unitDir := cfg.UnitDir
	fs := fakes.NewFiles(path.Dir(cfg.Root), unitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	units := fakes.NewUnits(fakes.NewUnitFiles(fs, unitDir))
	sn := &snaps{}
	var out bytes.Buffer
	acc := fakes.NewAccounts(fs)
	in := &Installer{Units: units, Directory: acc, Users: acc, Groups: acc, Files: fs, Snapshots: sn, Config: cfg,
		ConfigPath: ConfigPath, Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &fakes.Clock{}}
	ctx := context.Background()
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	l := layout.Layout{Root: cfg.Root}
	st, err := fs.Stat(l.Secrets())
	if err != nil || !st.IsDir || st.Mode != 0o700 || st.UID != 0 {
		t.Fatalf("secrets dir: %+v %v", st, err)
	}
	if b, _, err := fs.ReadFile(BinaryPath("1.2.3"), 1<<10); err != nil || string(b) != "ELF" {
		t.Fatalf("binary: %q %v", b, err)
	}
	if b, _, _ := fs.ReadFile(BinLink, 1<<10); string(b) != "symlink:"+BinaryPath("1.2.3") {
		t.Fatalf("link: %q", b)
	}
	if !contains(sn.taken, l.Secrets()) || !contains(sn.taken, BinLink) {
		t.Fatalf("snapshot misses paths: %v", sn.taken)
	}
	if _, err := in.Rollback(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if len(sn.restored) != len(sn.m.Entries) {
		t.Fatalf("restored %d of %d", len(sn.restored), len(sn.m.Entries))
	}
}

func TestInstallRejectsBadRelease(t *testing.T) {
	in := &Installer{Release: "1.0 ; x", Binary: []byte("x")}
	if _, err := in.Install(context.Background()); err == nil {
		t.Fatal("unsafe release accepted")
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
