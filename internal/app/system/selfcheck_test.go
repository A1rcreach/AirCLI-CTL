package system_test

import (
	"path"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/system"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func sealTree(t *testing.T, l layout.Layout) *hostfake.Files {
	t.Helper()
	exe := path.Join(l.Bin(), "airctl-test")
	cfg := l.Config()
	fs := hostfake.NewFiles(l.Root, l.Airctl(), l.Bin(), l.Etc(), l.Data(), l.HostData(), l.Secrets(), l.Backups(), path.Dir(layout.BinLink))
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(fs.EnsureDir(l.Root, 0o755, 0, 0))
	must(fs.EnsureDir(l.Airctl(), 0o755, 0, 0))
	must(fs.EnsureDir(l.Bin(), 0o755, 0, 0))
	must(fs.EnsureDir(l.Etc(), 0o751, 0, 0))
	must(fs.EnsureDir(l.Data(), 0o711, 0, 0))
	must(fs.EnsureDir(l.HostData(), 0o700, 0, 0))
	must(fs.EnsureDir(l.Secrets(), 0o711, 0, 0))
	must(fs.EnsureDir(l.Backups(), 0o711, 0, 0))
	must(fs.WriteFile(exe, []byte("x"), 0o755, 0, 0))
	must(fs.WriteFile(cfg, []byte("{}"), 0o600, 0, 0))
	must(fs.WriteFile(l.DB(), []byte("db"), 0o600, 0, 0))
	must(fs.EnsureDir(path.Dir(layout.BinLink), 0o755, 0, 0))
	must(fs.WriteFile(layout.BinLink, []byte("link"), 0o755, 0, 0))
	return fs
}

func TestSelfCheckOK(t *testing.T) {
	t.Parallel()
	l := layout.Layout{Root: "/aircreach"}
	fs := sealTree(t, l)
	exe := path.Join(l.Bin(), "airctl-test")
	if err := system.SelfCheck(fs, l, exe, l.Config()); err != nil {
		t.Fatal(err)
	}
}

func TestSelfCheckRejectsWritableRoot(t *testing.T) {
	t.Parallel()
	l := layout.Layout{Root: "/aircreach"}
	fs := sealTree(t, l)
	if err := fs.SetOwnerMode(l.Root, 0o775, 0, 0); err != nil {
		t.Fatal(err)
	}
	err := system.SelfCheck(fs, l, path.Join(l.Bin(), "airctl-test"), l.Config())
	if err == nil || !strings.Contains(err.Error(), "not group/other-writable") {
		t.Fatalf("got %v", err)
	}
}

func TestSelfCheckRejectsOpenHostData(t *testing.T) {
	t.Parallel()
	l := layout.Layout{Root: "/aircreach"}
	fs := sealTree(t, l)
	if err := fs.SetOwnerMode(l.HostData(), 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	err := system.SelfCheck(fs, l, path.Join(l.Bin(), "airctl-test"), l.Config())
	if err == nil || !strings.Contains(err.Error(), "group and other denied") {
		t.Fatalf("got %v", err)
	}
}

func TestSelfCheckRejectsUnsealedExecutable(t *testing.T) {
	t.Parallel()
	l := layout.Layout{Root: "/aircreach"}
	fs := sealTree(t, l)
	exe := path.Join(l.Bin(), "airctl-test")
	fs.Unsealed[exe] = true
	err := system.SelfCheck(fs, l, exe, l.Config())
	if err == nil || !strings.Contains(err.Error(), "not sealed") {
		t.Fatalf("got %v", err)
	}
}
