package docker

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

// Remapped restore creates under a temp name without starting, writes mounts,
// then swaps names. A failed write removes only the temp container; the old
// one stays. Success never issues /start for the new container and clears the
// remaps sidecar.
func TestRemappedRestoreNoStartKeepsOldOnFail(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	b.Archives = t.TempDir()
	e.Set(fakedocker.Container{ID: fakedocker.ID("web"), Name: "web", Image: "nginx:1.27", Status: "running",
		User:   "old:old",
		Ports:  []fakedocker.Port{{ContainerPort: 80, Proto: "tcp", HostPort: 8080}},
		Mounts: []fakedocker.Mount{{Type: "bind", Source: "/srv/web", Destination: "/usr/share/nginx/html", RW: true}},
		Labels: map[string]string{LabelService: "web"}})
	e.SetData("bind:/srv/web", map[string]string{"index.html": "original"})
	r := ref("web")
	params, _ := json.Marshal(map[string]any{"name": "web", "archive": "web-1.tar.gz"})
	if _, err := b.ExtAct(ctx, &r, extBackup, params); err != nil {
		t.Fatal(err)
	}
	side := filepath.Join(b.Archives, "web", "web-1.tar.gz.remaps.json")
	if err := os.WriteFile(side, []byte(`[{"run_as_user":"app","run_as_group":"app"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	create := map[string]any{
		"container": "web", "image": "nginx:1.27", "user": "app:app", "restart": "no",
		"ports":  []map[string]any{{"container": 80, "host": 18080, "proto": "tcp"}},
		"mounts": []map[string]any{{"type": "bind", "source": "/srv/web-b", "target": "/usr/share/nginx/html"}},
		"labels": map[string]string{LabelService: "web"},
	}
	restore, _ := json.Marshal(map[string]any{"name": "web", "archive": "web-1.tar.gz", "create": create})

	// failed write: old container remains under its name and id
	old, _ := e.ContainerByName("web")
	e.FailArchivePut = "disk full"
	beforeFail := len(e.Requests())
	if _, err := b.ExtAct(ctx, &r, extRestore, restore); err == nil {
		t.Fatal("expected put failure")
	}
	for _, req := range e.Requests()[beforeFail:] {
		if strings.HasSuffix(req, "/start") {
			t.Fatalf("start during failed remapped restore: %s", req)
		}
	}
	got, ok := e.ContainerByName("web")
	if !ok || got.ID != old.ID {
		t.Fatalf("old container lost after failed write: ok=%v got=%+v want id %s", ok, got, old.ID)
	}
	if _, ok := e.ContainerByName("web" + newSuffix); ok {
		t.Fatal("temp container must be removed after failed write")
	}
	if _, err := os.Stat(side); err != nil {
		t.Fatalf("sidecar must remain after failed restore: %v", err)
	}

	// success: no start for the new container; sidecar removed; remapped landing
	e.SetData("bind:/srv/web", map[string]string{"index.html": "changed"})
	beforeOK := len(e.Requests())
	now, err := b.ExtAct(ctx, &r, extRestore, restore)
	if err != nil {
		t.Fatal(err)
	}
	if now == nil || now.Docker == nil || now.Docker.Name != "web" {
		t.Fatalf("ref %+v", now)
	}
	for _, req := range e.Requests()[beforeOK:] {
		if strings.HasSuffix(req, "/start") {
			t.Fatalf("start during successful remapped restore: %s", req)
		}
	}
	c, ok := e.ContainerByName("web")
	if !ok || c.ID == old.ID || c.Status == "running" || c.User != "app:app" {
		t.Fatalf("landing %+v old=%s", c, old.ID)
	}
	if c.Ports[0].HostPort != 18080 {
		t.Fatalf("ports %+v", c.Ports)
	}
	if d := e.Data("bind:/srv/web-b"); d["index.html"] != "original" {
		t.Fatalf("data on new bind: %v", d)
	}
	if _, err := os.Stat(side); !os.IsNotExist(err) {
		t.Fatalf("sidecar should be removed on success: %v", err)
	}
}

// When the rename swap fails after stopping a running old container, recreate's
// restore puts the old container back under its name and starts it again.
func TestRemappedRestoreSwapFailRestoresRunningOld(t *testing.T) {
	ctx := context.Background()
	b, e, _ := serveEngine(t, fakedocker.Options{})
	b.Archives = t.TempDir()
	e.Set(fakedocker.Container{ID: fakedocker.ID("web"), Name: "web", Image: "nginx:1.27", Status: "running",
		User:   "old:old",
		Ports:  []fakedocker.Port{{ContainerPort: 80, Proto: "tcp", HostPort: 8080}},
		Mounts: []fakedocker.Mount{{Type: "bind", Source: "/srv/web", Destination: "/usr/share/nginx/html", RW: true}},
		Labels: map[string]string{LabelService: "web"}})
	e.SetData("bind:/srv/web", map[string]string{"index.html": "original"})
	r := ref("web")
	params, _ := json.Marshal(map[string]any{"name": "web", "archive": "web-1.tar.gz"})
	if _, err := b.ExtAct(ctx, &r, extBackup, params); err != nil {
		t.Fatal(err)
	}
	create := map[string]any{
		"container": "web", "image": "nginx:1.27", "user": "app:app", "restart": "no",
		"ports":  []map[string]any{{"container": 80, "host": 18080, "proto": "tcp"}},
		"mounts": []map[string]any{{"type": "bind", "source": "/srv/web-b", "target": "/usr/share/nginx/html"}},
		"labels": map[string]string{LabelService: "web"},
	}
	restore, _ := json.Marshal(map[string]any{"name": "web", "archive": "web-1.tar.gz", "create": create})
	old, _ := e.ContainerByName("web")
	e.FailRename = "rename refused"
	if _, err := b.ExtAct(ctx, &r, extRestore, restore); err == nil {
		t.Fatal("expected swap failure")
	}
	got, ok := e.ContainerByName("web")
	if !ok || got.ID != old.ID {
		t.Fatalf("old id/name lost: ok=%v got=%+v want %s", ok, got, old.ID)
	}
	if got.Status != "running" {
		t.Fatalf("old container should be running again, got %s", got.Status)
	}
	if _, ok := e.ContainerByName("web" + newSuffix); ok {
		t.Fatal("temp container must not remain")
	}
	if _, ok := e.ContainerByName("web" + oldSuffix); ok {
		t.Fatal("oldSuffix name must not remain")
	}
}
