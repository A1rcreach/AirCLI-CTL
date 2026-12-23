package files

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func TestStreamAndRestoreTarHostPaths(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	allowed := filepath.Join(base, "allowed")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(filepath.Join(allowed, "app/sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(allowed, "app/config.yaml"), []byte("key: val\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(allowed, "app/sub/data.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("topsecret"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := &Root{Allowed: []string{allowed}}

	// 1. Out-of-root path rejected.
	var buf bytes.Buffer
	if err := root.StreamTar(ctx, nil, []string{filepath.Join(outside, "secret.txt")}, &buf); !errors.Is(err, fault.SafetyCheck) {
		t.Fatalf("out-of-root path: want SafetyCheck, got %v", err)
	}

	// 2. Clean round-trip & determinism.
	var tar1, tar2 bytes.Buffer
	if err := root.StreamTar(ctx, nil, []string{filepath.Join(allowed, "app")}, &tar1); err != nil {
		t.Fatal(err)
	}
	if err := root.StreamTar(ctx, nil, []string{filepath.Join(allowed, "app")}, &tar2); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tar1.Bytes(), tar2.Bytes()) {
		t.Fatal("StreamTar is not deterministic")
	}

	// Overwrite and restore.
	if err := os.WriteFile(filepath.Join(allowed, "app/config.yaml"), []byte("corrupted"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := root.RestoreTar(ctx, nil, bytes.NewReader(tar1.Bytes())); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(allowed, "app/config.yaml"))
	if err != nil || string(got) != "key: val\n" {
		t.Fatalf("restored content = %q err=%v", got, err)
	}

	// 3. Symlink inside directory rejected on backup!
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(allowed, "app/escape")); err != nil {
		t.Fatal(err)
	}
	var badBuf bytes.Buffer
	if err := root.StreamTar(ctx, nil, []string{filepath.Join(allowed, "app")}, &badBuf); !errors.Is(err, fault.SafetyCheck) {
		t.Fatalf("symlink escape inside dir: want SafetyCheck, got %v", err)
	}
	_ = os.Remove(filepath.Join(allowed, "app/escape"))

	// 4. Symlink target path itself rejected on backup!
	if err := os.Symlink(outside, filepath.Join(allowed, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := root.StreamTar(ctx, nil, []string{filepath.Join(allowed, "linkdir")}, &badBuf); !errors.Is(err, fault.SafetyCheck) {
		t.Fatalf("symlink path itself: want SafetyCheck, got %v", err)
	}

	// 5. RestoreTar rejects symlink entries and path traversal.
	var evilTar bytes.Buffer
	tw := tar.NewWriter(&evilTar)
	_ = tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeSymlink,
		Name:     filepath.Join(allowed, "app/evil")[1:],
		Linkname: "/etc/passwd",
	})
	_ = tw.Close()
	if err := root.RestoreTar(ctx, nil, bytes.NewReader(evilTar.Bytes())); !errors.Is(err, fault.SafetyCheck) {
		t.Fatalf("restore symlink entry: want SafetyCheck, got %v", err)
	}
}
