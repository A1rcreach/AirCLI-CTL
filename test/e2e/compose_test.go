package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
)

const composeText = "services:\n  api:\n    image: shop-api:1\n  db:\n    image: postgres:16\n"

// composeState is a compose project shop (api and db, a one-off run of
// api beside them) brought up from file, and a lone container web.
func composeState(file string) fakedocker.State {
	st := dockerState()
	at := time.Unix(1796112000, 0)
	labels := func(service, number, oneoff string) map[string]string {
		return map[string]string{"com.docker.compose.project": "shop", "com.docker.compose.service": service,
			"com.docker.compose.container-number": number, "com.docker.compose.oneoff": oneoff,
			"com.docker.compose.config-hash": "h-" + service, "com.docker.compose.project.working_dir": filepath.Dir(file),
			"com.docker.compose.project.config_files": file}
	}
	img := "sha256:" + strings.Repeat("a", 64)
	st.Containers = append(st.Containers,
		fakedocker.Container{ID: fakedocker.ID("shop-db-1"), Name: "shop-db-1", Image: "nginx:1.27", ImageID: img, Status: "running",
			Labels: labels("db", "1", "False"), Logs: []fakedocker.LogEntry{{At: at, Text: "db ready"}}},
		fakedocker.Container{ID: fakedocker.ID("shop-api-1"), Name: "shop-api-1", Image: "nginx:1.27", ImageID: img, Status: "running",
			Labels: labels("api", "1", "False"), Logs: []fakedocker.LogEntry{{At: at.Add(time.Second), Text: "api ready"}}},
		fakedocker.Container{ID: fakedocker.ID("shop-api-run-1"), Name: "shop-api-run-1", Image: "nginx:1.27", ImageID: img, Status: "exited",
			Labels: labels("api", "1", "True")})
	return st
}

// A compose project is a service: registered it is observed only (its
// members aggregated, its file recorded but never written); adopted, a
// group start, stop and restart act on all its containers (not the
// one-off run), its logs are merged, its file is written through a plan
// and versioned in ctl.db, its rebuild recreates every member.
func TestDockerComposeProject(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := w.Files.EnsureDir("/home/ops/shop", 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	file := "/home/ops/shop/compose.yaml"
	if err := w.Files.WriteFile(file, []byte(composeText), 0o640, 0, 0); err != nil {
		t.Fatal(err)
	}
	w.StartDocker(composeState(file), fakedocker.Options{})
	ref := api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Project: "shop"}}
	var cands api.CandidatesResult
	w.Must("alice", api.OpServiceCandidates, api.Empty{}, &cands)
	if !slices.ContainsFunc(cands.Candidates, func(c api.Candidate) bool { return c.Ref.Docker != nil && c.Ref.Docker.Project == "shop" }) {
		t.Fatalf("candidates: %+v", cands)
	}
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "shop", Ref: ref}, nil)
	var info api.ServiceInfo
	w.Must("alice", api.OpServiceStatus, api.NameParams{Name: "shop"}, &info)
	n := info.Native
	if info.Phase != "running" || n == nil || n.Compose == nil || len(n.Compose.Members) != 2 || n.Compose.Members[0].Service != "api" ||
		!slices.Equal(n.Compose.ConfigFiles, []string{file}) {
		t.Fatalf("status: %+v native %+v", info, n)
	}
	var show api.ExtComposeShowResult
	w.Must("alice", "service.ext.docker.compose.show", api.ExtServiceParams{Name: "shop"}, &show)
	if show.Project != "shop" || len(show.Members) != 2 || show.WorkingDir != filepath.Dir(file) {
		t.Fatalf("compose.show: %+v", show)
	}
	// registered: the file is recorded, never written; no group action
	var imp api.ComposeImportResult
	w.Must("alice", api.OpServiceComposeImport, api.ComposeImportParams{Name: "shop", Note: "as found"}, &imp)
	if len(imp.Recorded) != 1 || imp.Recorded[0].Revision != 1 || imp.Recorded[0].Path != file || imp.Recorded[0].Source != "import" {
		t.Fatalf("import: %+v", imp)
	}
	w.Must("alice", api.OpServiceComposeImport, api.ComposeImportParams{Name: "shop"}, &imp)
	if len(imp.Recorded) != 0 || !slices.Equal(imp.Unchanged, []string{file}) {
		t.Fatalf("second import: %+v", imp)
	}
	set := api.ComposeSetParams{Name: "shop", Path: file, Text: composeText + "  cache:\n    image: redis:7\n", ExpectRevision: 1, Note: "cache"}
	if err := w.As("alice", api.OpServiceComposeSet, set, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("set on a registered project: %v", err)
	}
	if err := w.As("alice", api.OpServiceStop, api.NameParams{Name: "shop"}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("stop of a registered project: %v", err)
	}
	// reading the text needs service operations
	var hist api.ConfigHistoryResult
	w.Must("alice", api.OpServiceComposeHistory, api.ServiceConfigHistoryParams{Name: "shop"}, &hist)
	if len(hist.Versions) != 1 || hist.Versions[0].Size != len(composeText) || hist.Versions[0].Author != "alice" {
		t.Fatalf("history: %+v", hist)
	}
	if err := w.As("bob", api.OpServiceComposeShow, api.ServiceConfigShowParams{Name: "shop"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob reads the text: %v", err)
	}
	// a lone container is not a compose project
	adoptContainer(t, w, "web")
	if err := w.As("alice", api.OpServiceComposeHistory, api.ServiceConfigHistoryParams{Name: "web"}, nil); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("history of a container: %v", err)
	}

	// adopted: group actions, merged logs, the file written and versioned
	p := api.ServiceAdoptParams{Source: "compose", Ref: ref, Name: "shop", DryRun: true}
	var dry api.ServiceAdoptResult
	w.Must("alice", api.OpServiceAdopt, p, &dry)
	p.DryRun, p.Preview = false, dry.Preview
	w.Must("alice", api.OpServiceAdopt, p, nil)
	w.Must("alice", api.OpServiceStop, api.NameParams{Name: "shop"}, nil)
	if containerStatus(w, "shop-api-1") != "exited" || containerStatus(w, "shop-db-1") != "exited" || containerStatus(w, "web") != "running" {
		t.Fatalf("group stop: %s %s %s", containerStatus(w, "shop-api-1"), containerStatus(w, "shop-db-1"), containerStatus(w, "web"))
	}
	w.Must("alice", api.OpServiceStatus, api.NameParams{Name: "shop"}, &info)
	if info.Phase != "stopped" || !info.Capabilities.Ops["start"].OK || info.Capabilities.Ops["enable"].OK {
		t.Fatalf("stopped project: %s %+v", info.Phase, info.Capabilities.Ops)
	}
	w.Must("alice", api.OpServiceStart, api.NameParams{Name: "shop"}, nil)
	if containerStatus(w, "shop-api-1") != "running" || containerStatus(w, "shop-db-1") != "running" || containerStatus(w, "shop-api-run-1") != "exited" {
		t.Fatal("group start")
	}
	var logs api.LogsResult
	w.Must("alice", api.OpServiceLogs, api.ServiceLogsParams{Name: "shop", Tail: 10}, &logs)
	if len(logs.Lines) != 2 || logs.Lines[0].Text != "shop-db-1 | db ready" || logs.Lines[1].Text != "shop-api-1 | api ready" || logs.Cursor == "" {
		t.Fatalf("logs: %+v", logs)
	}
	set.ExpectRevision = 0
	if err := w.As("alice", api.OpServiceComposeSet, set, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("set on a stale version: %v", err)
	}
	set.ExpectRevision = 1
	if err := w.As("alice", api.OpServiceComposeSet, api.ComposeSetParams{Name: "shop", Path: "/etc/passwd", Text: "x", ExpectRevision: 0}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("set of a file outside the project: %v", err)
	}
	if err := w.As("bob", api.OpServiceComposeSet, set, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob sets: %v", err)
	}
	w.Must("alice", api.OpServiceComposeSet, set, nil)
	if raw, st, err := w.Files.ReadFile(file, 1<<20); err != nil || string(raw) != set.Text {
		t.Fatalf("file: %q %v", raw, err)
	} else if st.Mode&0o777 != 0o640 {
		t.Fatalf("mode: %o", st.Mode)
	}
	w.Must("alice", api.OpServiceComposeHistory, api.ServiceConfigHistoryParams{Name: "shop"}, &hist)
	if len(hist.Versions) != 2 || hist.Versions[0].Revision != 2 || hist.Versions[0].Source != "set" || hist.Versions[0].Note != "cache" {
		t.Fatalf("history: %+v", hist)
	}
	var v api.ConfigVersionResult
	w.Must("alice", api.OpServiceComposeShow, api.ServiceConfigShowParams{Name: "shop", Revision: 1}, &v)
	if v.Text != composeText || v.Source != "import" {
		t.Fatalf("version 1: %+v", v)
	}
	w.Must("alice", api.OpServiceComposeShow, api.ServiceConfigShowParams{Name: "shop"}, &v)
	if v.Revision != 2 || v.Text != set.Text {
		t.Fatalf("newest: %+v", v)
	}
	if err := w.As("alice", api.OpServiceComposeShow, api.ServiceConfigShowParams{Name: "shop", Revision: 9}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("version 9: %v", err)
	}
	// the same text again records nothing
	set.ExpectRevision = 2
	if err := w.As("alice", api.OpServiceComposeSet, set, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("same text: %v", err)
	}
	// rebuild recreates every member, the one-off run left alone
	w.Must("alice", "service.ext.docker.compose.rebuild", api.ExtServiceParams{Name: "shop"}, nil)
	for _, name := range []string{"shop-api-1", "shop-db-1"} {
		if c, ok := w.Docker.ContainerByName(name); !ok || c.ID == fakedocker.ID(name) || c.Status != "running" {
			t.Fatalf("%s after rebuild: %+v", name, c)
		}
	}
	if c, _ := w.Docker.ContainerByName("shop-api-run-1"); c.ID != fakedocker.ID("shop-api-run-1") {
		t.Fatal("rebuild touched the one-off run")
	}
	// a container's own operations are not a project's
	if err := w.As("alice", "service.ext.docker.pause", api.ExtServiceParams{Name: "shop"}, nil); err == nil {
		t.Fatal("pause of a project")
	}
	if err := w.As("alice", opExec, api.ExecParams{Name: "shop", Cmd: []string{"sh"}}, nil); err == nil {
		t.Fatal("exec in a project")
	}
	// the versions go with the service
	w.Must("alice", api.OpServiceDelete, api.NameParams{Name: "shop"}, nil)
	w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "shop", Ref: ref}, nil)
	w.Must("alice", api.OpServiceComposeHistory, api.ServiceConfigHistoryParams{Name: "shop"}, &hist)
	if len(hist.Versions) != 0 {
		t.Fatalf("history after delete: %+v", hist)
	}
}

// Podman: a compose project is observed and acted on as a group, but its
// file is not written and it is not rebuilt.
func TestDockerComposePodman(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := w.Files.EnsureDir("/home/ops/shop", 0o755, 0, 0); err != nil {
		t.Fatal(err)
	}
	file := "/home/ops/shop/compose.yaml"
	if err := w.Files.WriteFile(file, []byte(composeText), 0o644, 0, 0); err != nil {
		t.Fatal(err)
	}
	w.StartDocker(composeState(file), fakedocker.Options{Flavor: "podman"})
	ref := api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Project: "shop"}}
	p := api.ServiceAdoptParams{Source: "compose", Ref: ref, Name: "shop", DryRun: true}
	var dry api.ServiceAdoptResult
	w.Must("alice", api.OpServiceAdopt, p, &dry)
	p.DryRun, p.Preview = false, dry.Preview
	w.Must("alice", api.OpServiceAdopt, p, nil)
	var info api.ServiceInfo
	w.Must("alice", api.OpServiceStatus, api.NameParams{Name: "shop"}, &info)
	if c := info.Capabilities.Ext[api.ExtDockerComposeRebuild]; c.OK || c.Reason.Key != "err.detail.docker.podman_compose_readonly" {
		t.Fatalf("rebuild on podman: %+v", c)
	}
	if _, ok := info.Capabilities.Ext[api.ExtDockerComposeWrite]; ok {
		t.Fatal("compose.write (a plan step) listed as an operation")
	}
	w.Must("alice", api.OpServiceRestart, api.NameParams{Name: "shop"}, nil)
	var imp api.ComposeImportResult
	w.Must("alice", api.OpServiceComposeImport, api.ComposeImportParams{Name: "shop"}, &imp)
	if err := w.As("alice", api.OpServiceComposeSet, api.ComposeSetParams{Name: "shop", Path: file, Text: "services: {}\n", ExpectRevision: 1}, nil); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("set on podman: %v", err)
	}
	if err := w.As("alice", "service.ext.docker.compose.rebuild", api.ExtServiceParams{Name: "shop"}, nil); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("rebuild on podman: %v", err)
	}
}
