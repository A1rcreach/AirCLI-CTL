package docker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

// StreamContainerBackup streams deterministic tar (container.json + mounts)
// without writing any .tar.gz file; StreamContainerRestore puts mount data back.
func TestBackupRestoreStream(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	e.Set(fakedocker.Container{ID: fakedocker.ID("bk"), Name: "bk", Image: "nginx:1.27", Status: "running",
		Mounts: []fakedocker.Mount{
			{Type: "volume", Name: "bkdata", Destination: "/data", RW: true},
			{Type: "bind", Source: "/srv/bk", Destination: "/etc/bk"},
			{Type: "tmpfs", Destination: "/tmp"},
		}})
	e.SetData("volume:bkdata", map[string]string{"a": "1", "d/b": "2"})
	e.SetData("bind:/srv/bk", map[string]string{"conf": "x"})
	r := ref("bk")

	if err := b.StreamContainerBackup(ctx, &r, []string{"rel"}, &bytes.Buffer{}); !errors.Is(err, fault.Invalid) {
		t.Fatalf("relative mount: want Invalid, got %v", err)
	}

	var tarBuf bytes.Buffer
	if err := b.StreamContainerBackup(ctx, &r, nil, &tarBuf); err != nil {
		t.Fatal(err)
	}
	// Deterministic tar: second backup with same clock produces identical bytes.
	var tarBuf2 bytes.Buffer
	if err := b.StreamContainerBackup(ctx, &r, nil, &tarBuf2); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(tarBuf.Bytes(), tarBuf2.Bytes()) {
		t.Fatal("expected deterministic tar output across repeated streams")
	}

	// Mutate mount data, then restore only /data.
	e.SetData("volume:bkdata", map[string]string{"a": "changed", "c": "new"})
	e.SetData("bind:/srv/bk", map[string]string{"conf": "y"})
	if _, err := b.StreamContainerRestore(ctx, &r, []string{"/data"}, nil, bytes.NewReader(tarBuf.Bytes())); err != nil {
		t.Fatal(err)
	}
	if d := e.Data("volume:bkdata"); d["a"] != "1" || d["d/b"] != "2" || d["c"] != "new" {
		t.Errorf("volume after restore %v", d)
	}
	if d := e.Data("bind:/srv/bk"); d["conf"] != "y" {
		t.Errorf("a mount not chosen was restored: %v", d)
	}
	if c, _ := e.ContainerByName("bk"); c.Status != "running" {
		t.Errorf("container %s after restore", c.Status)
	}

	// Mount not present in stream -> Invalid.
	if _, err := b.StreamContainerRestore(ctx, &r, []string{"/tmp"}, nil, bytes.NewReader(tarBuf.Bytes())); !errors.Is(err, fault.Invalid) {
		t.Errorf("mount absent from stream: %v", err)
	}

	// Reject raw non-tar/gzip input.
	if _, err := b.StreamContainerRestore(ctx, &r, nil, nil, bytes.NewReader([]byte{0x1f, 0x8b, 0x08, 0x00})); !errors.Is(err, fault.SafetyCheck) {
		t.Errorf("raw gzip input: want SafetyCheck, got %v", err)
	}

	// Image mismatch -> Conflict.
	c, _ := e.ContainerByName("bk")
	c.Image = "nginx:1.28"
	e.Set(c)
	if _, err := b.StreamContainerRestore(ctx, &r, []string{"/data"}, nil, bytes.NewReader(tarBuf.Bytes())); !errors.Is(err, fault.Conflict) {
		t.Errorf("another image: %v", err)
	}
}

func TestImageCheck(t *testing.T) {
	ctx := context.Background()
	st := world()
	st.Images = append(st.Images, fakedocker.Image{ID: "sha256:c1", Tags: []string{"app:1"}, Digest: "sha256:old"})
	st.Registry = append(st.Registry, fakedocker.Image{ID: "sha256:c2", Tags: []string{"app:1"}, Digest: "sha256:new"})
	st.Containers = append(st.Containers, fakedocker.Container{ID: fakedocker.ID("app"), Name: "app", Image: "app:1", Status: "running"},
		fakedocker.Container{ID: fakedocker.ID("pinned"), Name: "pinned", Image: "app@sha256:old", Status: "running"})
	sock := filepath.Join(t.TempDir(), "docker.sock")
	e, err := fakedocker.Serve(sock, st, fakedocker.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	b := &Backend{Socket: sock, Clock: fixed{}}
	r := ref("app")
	raw, err := b.ExtRead(ctx, &r, extImageCheck, []byte(`{"name":"app"}`))
	var got struct {
		Image, Remote string
		Local         []string
		Update        bool
	}
	if err != nil || json.Unmarshal(raw, &got) != nil || !got.Update || got.Remote != "sha256:new" || len(got.Local) != 1 || got.Local[0] != "sha256:old" {
		t.Fatalf("check %s %v", raw, err)
	}
	p := ref("pinned")
	if _, err := b.ExtRead(ctx, &p, extImageCheck, []byte(`{"name":"pinned"}`)); !errors.Is(err, fault.Unsupported) {
		t.Errorf("pinned: %v", err)
	}
}
