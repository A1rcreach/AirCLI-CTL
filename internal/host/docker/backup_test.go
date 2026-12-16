package docker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

// An archive holds container.json and each mount's data; its undo removes
// it; a restore puts the data back (files of the archive replace those of
// the same name, others stay) and needs the image the archive came from.
func TestBackupRestore(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	b.Archives = t.TempDir()
	e.Set(fakedocker.Container{ID: fakedocker.ID("bk"), Name: "bk", Image: "nginx:1.27", Status: "running",
		Mounts: []fakedocker.Mount{{Type: "volume", Name: "bkdata", Destination: "/data", RW: true}, {Type: "bind", Source: "/srv/bk", Destination: "/etc/bk"}, {Type: "tmpfs", Destination: "/tmp"}}})
	e.SetData("volume:bkdata", map[string]string{"a": "1", "d/b": "2"})
	e.SetData("bind:/srv/bk", map[string]string{"conf": "x"})
	r := ref("bk")
	params := []byte(`{"name":"bk","archive":"bk-1.tar.gz"}`)
	for _, bad := range []string{`{"name":"bk","archive":"../x.tar.gz"}`, `{"name":"bk","archive":"x.zip"}`, `{"name":"bk","archive":"b.tar.gz","mounts":["rel"]}`} {
		if _, err := b.ExtUndoOf(ctx, &r, extBackup, []byte(bad)); !errors.Is(err, fault.Invalid) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	undo, err := b.ExtUndoOf(ctx, &r, extBackup, params)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ExtAct(ctx, &r, extBackup, params); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(b.Archives, "bk", "bk-1.tar.gz")
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("archive %v %v", st, err)
	}
	if ok, err := b.ExtDone(ctx, &r, extBackup, params); !ok || err != nil {
		t.Fatalf("done %v %v", ok, err)
	}
	if _, err := b.ExtUndoOf(ctx, &r, extBackup, params); !errors.Is(err, fault.Conflict) {
		t.Errorf("archive made twice: %v", err)
	}
	raw, err := b.ExtRead(ctx, &r, extBackups, []byte(`{"name":"bk"}`))
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Archives []struct {
			Archive, Image, Container string
			Mounts                    []string
		}
	}
	if err := json.Unmarshal(raw, &list); err != nil || len(list.Archives) != 1 || list.Archives[0].Image != "nginx:1.27" ||
		len(list.Archives[0].Mounts) != 2 || list.Archives[0].Mounts[0] != "/data" || list.Archives[0].Container != "bk" {
		t.Fatalf("list %s %v", raw, err)
	}
	e.SetData("volume:bkdata", map[string]string{"a": "changed", "c": "new"})
	e.SetData("bind:/srv/bk", map[string]string{"conf": "y"})
	only := []byte(`{"name":"bk","archive":"bk-1.tar.gz","mounts":["/data"]}`)
	if _, err := b.ExtUndoOf(ctx, &r, extRestore, only); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ExtAct(ctx, &r, extRestore, only); err != nil {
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
	if _, err := b.ExtUndoOf(ctx, &r, extRestore, []byte(`{"name":"bk","archive":"bk-1.tar.gz","mounts":["/tmp"]}`)); !errors.Is(err, fault.Invalid) {
		t.Errorf("a mount the archive lacks: %v", err)
	}
	if _, err := b.ExtUndoOf(ctx, &r, extRestore, []byte(`{"name":"bk","archive":"gone.tar.gz"}`)); !errors.Is(err, fault.NotFound) {
		t.Errorf("no such archive: %v", err)
	}
	c, _ := e.ContainerByName("bk")
	c.Image = "nginx:1.28"
	e.Set(c)
	if _, err := b.ExtUndoOf(ctx, &r, extRestore, only); !errors.Is(err, fault.Conflict) {
		t.Errorf("another image: %v", err)
	}
	if ok, _ := b.ExtDone(ctx, &r, extRestore, only); ok {
		t.Error("a restore is never known done")
	}
	if err := b.ExtUndo(ctx, &r, extBackup, undo); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Errorf("undo left the archive: %v", err)
	}
	b.Archives = ""
	if _, err := b.ExtUndoOf(ctx, &r, extBackup, params); !errors.Is(err, fault.Unsupported) {
		t.Errorf("no archive directory: %v", err)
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
