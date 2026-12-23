package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/docker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

// detail is a string field of an operation's result detail.
func detail(r api.OpResult, key string) string {
	m, _ := r.Detail.(map[string]any)
	s, _ := m[key].(string)
	return s
}

// A docker service's archive holds its container's configuration and
// the data of its mounts; restore (admin, critical)
// puts chosen mounts back, the container stopped meanwhile; an archive
// of another image is refused; a registered container is archived but
// never restored into.
func TestDockerBackupRestore(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	st := dockerState()
	st.Containers[0].Mounts = append(st.Containers[0].Mounts, fakedocker.Mount{Type: "volume", Name: "data", Destination: "/data", RW: true})
	st.Containers = append(st.Containers, fakedocker.Container{ID: fakedocker.ID("seen"), Name: "seen", Image: "nginx:1.27", Status: "running", RestartPolicy: "no",
		Mounts: []fakedocker.Mount{{Type: "volume", Name: "seen", Destination: "/var/seen", RW: true}}})
	e := w.StartDocker(st, fakedocker.Options{})
	e.SetData("volume:data", map[string]string{"a.txt": "one", "sub/b.txt": "two"})
	e.SetData("bind:/srv/web-data", map[string]string{"index.html": "hi"})
	adoptContainer(t, w, "web")
	if err := w.As("alice", api.OpServiceBackup, api.ServiceBackupParams{Name: "web", Mounts: []string{"/nope"}}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("backup of a path that is no mount: %v", err)
	}
	var res api.OpResult
	w.Must("alice", api.OpServiceBackup, api.ServiceBackupParams{Name: "web"}, &res)
	archive := detail(res, "archive")
	if !strings.HasPrefix(archive, "web-") || !strings.HasSuffix(detail(res, "path"), "/web/"+archive) {
		t.Fatalf("backup: %+v", res)
	}
	if st, err := os.Stat(filepath.Join(w.DockerArchives, "web", archive)); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("archive file: %v %v", st, err)
	}
	var list api.ExtBackupsResult
	w.Must("bob", "service.ext.docker.backup.list", api.ExtServiceParams{Name: "web"}, &list)
	if len(list.Archives) != 1 || list.Archives[0].Archive != archive || list.Archives[0].Image != "nginx:1.27" ||
		!slices.Equal(list.Archives[0].Mounts, []string{"/usr/share/nginx/html", "/data"}) {
		t.Fatalf("backup list: %+v", list)
	}
	e.SetData("volume:data", map[string]string{"a.txt": "changed", "c.txt": "new"})
	e.SetData("bind:/srv/web-data", map[string]string{"index.html": "edited"})
	restore := api.ServiceRestoreParams{Name: "web", Archive: archive, Mounts: []string{"/data"}}
	w.Permit("bob", "service.restart")
	if err := w.As("bob", api.OpServiceRestore, restore, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob restores: %v", err)
	}
	before := len(e.Requests())
	w.Must("alice", api.OpServiceRestore, restore, nil)
	if d := e.Data("volume:data"); d["a.txt"] != "one" || d["sub/b.txt"] != "two" || d["c.txt"] != "new" {
		t.Fatalf("volume after restore: %v", d)
	}
	if d := e.Data("bind:/srv/web-data"); d["index.html"] != "edited" {
		t.Fatalf("a mount not chosen was restored: %v", d)
	}
	var acts []string
	for _, r := range e.Requests()[before:] {
		if strings.HasSuffix(r, "/stop") || strings.HasSuffix(r, "/start") || strings.Contains(r, "/archive?") {
			acts = append(acts, r[strings.LastIndex(r, "/"):])
		}
	}
	if len(acts) != 3 || acts[0] != "/stop" || !strings.HasPrefix(acts[1], "/archive?") || acts[2] != "/start" || containerStatus(w, "web") != "running" {
		t.Fatalf("restore acts %v, status %s", acts, containerStatus(w, "web"))
	}
	for _, c := range []struct {
		p    api.ServiceRestoreParams
		code api.Code
	}{
		{api.ServiceRestoreParams{Name: "web", Archive: "gone.tar.gz"}, api.CodeNotFound},
		{api.ServiceRestoreParams{Name: "web", Archive: "../x.tar.gz"}, api.CodeInvalid},
		{api.ServiceRestoreParams{Name: "web", Archive: archive, Mounts: []string{"/tmp"}}, api.CodeInvalid},
	} {
		if err := w.As("alice", api.OpServiceRestore, c.p, nil); world.Code(err) != c.code {
			t.Fatalf("restore %+v: %v", c.p, err)
		}
	}
	c, _ := w.Docker.ContainerByName("web")
	c.Image = "nginx:1.28"
	e.Set(c)
	if err := w.As("alice", api.OpServiceRestore, restore, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("restore across images: %v", err)
	}
	// registered: archived, never restored into
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "seen", Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "seen"}}}, nil)
	w.Must("alice", api.OpServiceBackup, api.ServiceBackupParams{Name: "seen"}, &res)
	if err := w.As("alice", api.OpServiceRestore, api.ServiceRestoreParams{Name: "seen", Archive: detail(res, "archive")}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("restore into a registered container: %v", err)
	}
	if d := w.CTL.Dispatcher.Ops[api.OpServiceRestore]; d.Confirm != api.ConfirmCritical {
		t.Fatalf("restore confirm %s", d.Confirm)
	}
}

// The update hint compares the engine's digest of the image with the
// registry's; Podman does not offer it.
func TestDockerImageCheck(t *testing.T) {
	t.Parallel()
	for _, flavor := range []string{"", "podman"} {
		w := world.New(t)
		st := dockerState()
		st.Images[0].Digest = "sha256:" + strings.Repeat("1", 64)
		st.Registry = []fakedocker.Image{{ID: "sha256:" + strings.Repeat("c", 64), Tags: []string{"nginx:1.27"}, Digest: "sha256:" + strings.Repeat("2", 64)}}
		w.StartDocker(st, fakedocker.Options{Flavor: flavor})
		adoptContainer(t, w, "web")
		var r api.ExtImageCheckResult
		err := w.As("bob", "service.ext.docker.image.check", api.ExtServiceParams{Name: "web"}, &r)
		if flavor == "podman" {
			var info api.ServiceInfo
			w.Must("alice", api.OpServiceStatus, api.NameParams{Name: "web"}, &info)
			if c := info.Capabilities.Ext[api.ExtDockerImageCheck]; c.OK || c.Reason.Key != docker.NoPodmanImageCheck || world.Code(err) != api.CodeUnsupported {
				t.Fatalf("podman: %+v %v", c, err)
			}
			continue
		}
		if err != nil || !r.Update || r.Image != "nginx:1.27" || r.Remote != st.Registry[0].Digest || !slices.Equal(r.Local, []string{st.Images[0].Digest}) {
			t.Fatalf("check: %+v %v", r, err)
		}
	}
}

// The built-in templates are valid contracts: each one is created as a
// managed service under a name of its own, and nginx installs.
func TestServiceTemplates(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.StartDocker(dockerState(), fakedocker.Options{})
	var r api.ServiceTemplateListResult
	w.Must("bob", api.OpServiceTemplateList, api.Empty{}, &r)
	var ids []string
	for _, tpl := range r.Templates {
		ids = append(ids, tpl.ID)
		spec := tpl.Spec
		spec.Name = "t-" + tpl.ID
		if spec.Runtime.Docker == nil || tpl.Description == "" {
			t.Fatalf("template %+v", tpl)
		}
		w.Must("alice", api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: spec}, nil)
	}
	if !slices.Equal(ids, []string{"nginx", "redis", "registry"}) {
		t.Fatalf("templates %v", ids)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "t-nginx"}, nil)
	if c, ok := w.Docker.ContainerByName("t-nginx"); !ok || c.Status != "running" || c.Image != "nginx:1.27" {
		t.Fatalf("t-nginx: %+v", c)
	}
}

// Remapped restore rebuilds the managed container from the remapped Spec
// (run identity, bind path, host port), writes archive data into the new
// bind, and leaves the service stopped for an explicit service.start.
func TestDockerRemappedRestoreRebuildsContainer(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	st := dockerState()
	st.Images = append(st.Images, fakedocker.Image{ID: "sha256:" + strings.Repeat("d", 64), Tags: []string{"redis:7"}, Size: 1 << 20, Created: 1796000000})
	w.StartDocker(st, fakedocker.Options{})
	var list api.ServiceTemplateListResult
	w.Must("bob", api.OpServiceTemplateList, api.Empty{}, &list)
	var spec api.ServiceSpec
	for _, tpl := range list.Templates {
		if tpl.ID == "redis" {
			spec = tpl.Spec
			break
		}
	}
	spec.Name = "cache"
	spec.Runtime.Docker.User = "999:999"
	w.Must("alice", api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: spec}, nil)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "cache"}, nil)
	c, ok := w.Docker.ContainerByName("cache")
	if !ok || c.Status != "running" || c.User != "999:999" {
		t.Fatalf("installed: %+v", c)
	}
	bind := "/aircreach/services/cache/data"
	e := w.Docker
	e.SetData("bind:"+bind, map[string]string{"dump.rdb": "original"})
	var res api.OpResult
	w.Must("alice", api.OpServiceBackup, api.ServiceBackupParams{Name: "cache"}, &res)
	archive := detail(res, "archive")
	e.SetData("bind:"+bind, map[string]string{"dump.rdb": "changed"})
	remaps := []api.NodeRestoreRemap{{
		RunAsUser: "app", RunAsGroup: "app",
		PathFrom: "data", PathTo: "data-b",
		PortFrom: 6379, PortTo: 16379,
	}}
	side := filepath.Join(w.DockerArchives, "cache", archive+".remaps.json")
	if err := os.WriteFile(side, []byte(`{"job_id":"","content_sha256":"","remaps":[{"run_as_user":"app","run_as_group":"app"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := len(e.Requests())
	oldID := c.ID
	w.Must("alice", api.OpServiceRestore, api.ServiceRestoreParams{Name: "cache", Archive: archive, Remaps: remaps}, nil)
	for _, req := range e.Requests()[before:] {
		if strings.HasSuffix(req, "/start") {
			t.Fatalf("remapped restore must not start: %s", req)
		}
	}
	if _, err := os.Stat(side); !os.IsNotExist(err) {
		t.Fatalf("remaps sidecar must be removed after success: %v", err)
	}
	// local restore without remaps must not rebuild again (sidecar gone)
	c2, _ := w.Docker.ContainerByName("cache")
	w.Must("alice", api.OpServiceRestore, api.ServiceRestoreParams{Name: "cache", Archive: archive}, nil)
	c3, _ := w.Docker.ContainerByName("cache")
	if c3.ID != c2.ID {
		t.Fatalf("local restore rebuilt container %s -> %s", c2.ID, c3.ID)
	}
	c, ok = w.Docker.ContainerByName("cache")
	if c.ID == oldID {
		t.Fatal("expected new container id after remapped restore")
	}
	if !ok {
		t.Fatal("container missing after remapped restore")
	}
	if c.User != "app:app" {
		t.Fatalf("user not remapped on container: %q", c.User)
	}
	if c.Status == "running" {
		t.Fatalf("remapped restore must leave container stopped, got %s", c.Status)
	}
	newBind := "/aircreach/services/cache/data-b"
	foundNew := false
	for _, m := range c.Mounts {
		if m.Type == "bind" && m.Source == newBind && m.Destination == "/data" {
			foundNew = true
		}
		if m.Type == "bind" && m.Source == bind {
			t.Fatalf("old bind still present: %+v", c.Mounts)
		}
	}
	if !foundNew {
		t.Fatalf("new bind missing: %+v", c.Mounts)
	}
	portOK := false
	for _, p := range c.Ports {
		if p.ContainerPort == 6379 && p.HostPort == 16379 {
			portOK = true
		}
		if p.HostPort == 6379 {
			t.Fatalf("old host port still published: %+v", c.Ports)
		}
	}
	if !portOK {
		t.Fatalf("port not remapped: %+v", c.Ports)
	}
	if d := e.Data("bind:" + newBind); d["dump.rdb"] != "original" {
		t.Fatalf("data not on remapped path: %v", d)
	}
	var info api.ServiceInfo
	w.Must("alice", api.OpServiceStatus, api.NameParams{Name: "cache"}, &info)
	if info.Desired.State != "stopped" {
		t.Fatalf("desired after remapped restore: %+v", info.Desired)
	}
	adoptContainer(t, w, "web")
	if err := w.As("alice", api.OpServiceRestore, api.ServiceRestoreParams{Name: "web", Archive: "x.tar.gz", Remaps: remaps}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("adopted remapped restore: %v", err)
	}
}
