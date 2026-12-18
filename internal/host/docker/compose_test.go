package docker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

func TestComposeConfigFiles(t *testing.T) {
	many := strings.Repeat("/a.yml,", ComposeMaxFiles+3)
	for _, c := range []struct {
		label string
		want  []string
	}{
		{"/srv/x/compose.yml", []string{"/srv/x/compose.yml"}},
		{"/srv/x/a.yml, /srv/x/b.yml", []string{"/srv/x/a.yml", "/srv/x/b.yml"}},
		{"compose.yml,/srv/../etc/x.yml,/srv/x/./y.yml", []string{}},
		{"", []string{}},
		{many, slices.Repeat([]string{"/a.yml"}, ComposeMaxFiles)},
	} {
		if got := configFiles(map[string]string{ComposeConfigFiles: c.label}); !slices.Equal(got, c.want) {
			t.Errorf("%q: %v", c.label, got)
		}
	}
}

// composeEngine serves the default world plus project p: db (running),
// api (stopped) and a one-off run of api, brought up from file.
func composeEngine(t *testing.T, file string, o fakedocker.Options) (*Backend, *fakedocker.Engine) {
	t.Helper()
	b, e, _ := serveEngine(t, o)
	for _, c := range []struct{ name, service, oneoff, status string }{{"p-db-1", "db", "False", "running"}, {"p-api-1", "api", "False", "exited"}, {"p-api-run-1", "api", "True", "exited"}} {
		e.Set(fakedocker.Container{ID: fakedocker.ID(c.name), Name: c.name, Image: "nginx:1.27", Status: c.status,
			Labels: map[string]string{ComposeProject: "p", ComposeService: c.service, ComposeNumber: "1", ComposeOneoff: c.oneoff,
				ComposeConfigFiles: file, ComposeWorkingDir: filepath.Dir(file)}})
	}
	return b, e
}

func project(p string) spi.Ref {
	return spi.Ref{Kind: spi.RuntimeDocker, Docker: &spi.DockerRef{Project: p}}
}

// A project is its labelled containers (one-off runs left out), ordered
// by compose service; start leaves the running ones, stop goes the other
// way round; enable and reload are not a project's.
func TestComposeProject(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "compose.yml")
	b, e := composeEngine(t, file, fakedocker.Options{})
	o, err := b.Observe(ctx, project("p"))
	if err != nil || !o.Present || o.Native.Compose == nil {
		t.Fatalf("observe %+v %v", o, err)
	}
	var names []string
	for _, m := range o.Native.Compose.Members {
		names = append(names, m.Component+"/"+m.Name)
	}
	if !slices.Equal(names, []string{"api/p-api-1", "db/p-db-1"}) || !slices.Equal(o.Native.Compose.ConfigFiles, []string{file}) {
		t.Fatalf("members %v files %v", names, o.Native.Compose.ConfigFiles)
	}
	c := b.Describe(ctx, project("p"), o)
	if !c.Ops[spi.ActStart].OK || !c.Ops[spi.ActStop].OK || c.Ops[spi.ActEnable].OK || c.Ops[spi.ActReload].OK || c.Ext[extComposeFiles].OK != true || c.Ext["pause"].OK {
		t.Fatalf("caps %+v", c)
	}
	if err := b.Act(ctx, project("p"), spi.ActEnable); !errors.Is(err, fault.Unsupported) {
		t.Errorf("enable: %v", err)
	}
	before := len(e.Requests())
	if err := b.Act(ctx, project("p"), spi.ActStart); err != nil {
		t.Fatal(err)
	}
	if err := b.Act(ctx, project("p"), spi.ActStop); err != nil {
		t.Fatal(err)
	}
	var acts []string
	for _, r := range e.Requests()[before:] {
		if strings.Contains(r, "/containers/") && (strings.HasSuffix(r, "/start") || strings.HasSuffix(r, "/stop")) {
			acts = append(acts, r)
		}
	}
	want := []string{"POST /containers/" + fakedocker.ID("p-api-1") + "/start", "POST /containers/" + fakedocker.ID("p-db-1") + "/stop",
		"POST /containers/" + fakedocker.ID("p-api-1") + "/stop"}
	if len(acts) != len(want) {
		t.Fatalf("acts %v", acts)
	}
	for i := range want {
		if !strings.Contains(acts[i], strings.TrimPrefix(want[i], "POST ")) {
			t.Fatalf("acts %v, want %v", acts, want)
		}
	}
	if o, _ := b.Observe(ctx, project("q")); o.Present {
		t.Error("unknown project present")
	}
	if c := b.Describe(ctx, project("q"), spi.Observation{}); c.Ops[spi.ActStart].OK || c.Ext[extComposeShow].OK {
		t.Errorf("absent project caps %+v", c)
	}
}

// compose.files reads the files without following a symlink; compose.write
// keeps the file's mode and is undone to the old text.
func TestComposeFiles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	file := filepath.Join(dir, "compose.yml")
	if err := os.WriteFile(file, []byte("services: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, e := composeEngine(t, file, fakedocker.Options{})
	b.Files = osFiles{}
	r := project("p")
	raw, err := b.ExtRead(ctx, &r, extComposeFiles, []byte(`{"name":"p"}`))
	if err != nil {
		t.Fatal(err)
	}
	var res composeFilesResult
	if err := json.Unmarshal(raw, &res); err != nil || len(res.Files) != 1 || res.Files[0].Text != "services: {}\n" || len(res.Missing) != 0 {
		t.Fatalf("files %s %v", raw, err)
	}
	params := []byte(`{"name":"p","path":"` + file + `","text":"services:\n  x: {}\n"}`)
	undo, err := b.ExtUndoOf(ctx, &r, extComposeWrite, params)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.ExtAct(ctx, &r, extComposeWrite, params); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(file); string(got) != "services:\n  x: {}\n" {
		t.Fatalf("written %q", got)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	if ok, err := b.ExtDone(ctx, &r, extComposeWrite, params); !ok || err != nil {
		t.Errorf("done %v %v", ok, err)
	}
	if err := b.ExtUndo(ctx, &r, extComposeWrite, undo); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(file); string(got) != "services: {}\n" {
		t.Fatalf("undone %q", got)
	}
	other := []byte(`{"name":"p","path":"/etc/passwd","text":"x"}`)
	if _, err := b.ExtUndoOf(ctx, &r, extComposeWrite, other); !errors.Is(err, fault.Invalid) {
		t.Errorf("a file outside the project: %v", err)
	}
	// a symlink in the file's place is not followed
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/hostname", file); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ExtRead(ctx, &r, extComposeFiles, []byte(`{"name":"p"}`)); !errors.Is(err, fault.SafetyCheck) {
		t.Errorf("symlink: %v", err)
	}
	// gone: listed as missing
	_ = os.Remove(file)
	raw, err = b.ExtRead(ctx, &r, extComposeFiles, []byte(`{"name":"p"}`))
	if err != nil || !strings.Contains(string(raw), `"missing":["`+file) {
		t.Errorf("missing %s %v", raw, err)
	}
	_ = e
}

type osFiles struct{ spi.Files }

func (osFiles) ReadFile(abs string, max int64) ([]byte, spi.FileInfo, error) {
	d, err := fsx.OpenDir(filepath.Dir(abs))
	if err != nil {
		return nil, spi.FileInfo{}, err
	}
	defer d.Close()
	b, st, err := d.ReadFile(filepath.Base(abs), max)
	if err != nil {
		return nil, spi.FileInfo{}, err
	}
	return b, spi.FileInfo{Mode: st.Mode, UID: st.Uid, GID: st.Gid}, nil
}

func (osFiles) WriteFile(abs string, data []byte, mode uint32, uid, gid int) error {
	d, err := fsx.OpenDir(filepath.Dir(abs))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.WriteFile(filepath.Base(abs), data, mode, uid, gid)
}

func (osFiles) Remove(abs string) error {
	d, err := fsx.OpenDir(filepath.Dir(abs))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Remove(filepath.Base(abs))
}
