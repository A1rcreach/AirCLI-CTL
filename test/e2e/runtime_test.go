package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/install"
)

// The lifecycle operations follow the service's capabilities: an action
// the phase does not allow is AIR-UNSUPPORTED with the reason status
// reports, and nothing is sent to the machine; the allowed one runs.
func TestLifecycleFollowsCapabilities(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.*")
	installed(t, w, "web")
	var info api.ServiceInfo
	w.Must("bob", api.OpServiceStatus, api.NameParams{Name: "web"}, &info)
	if info.Phase != "running" || info.Capabilities == nil || info.Capabilities.Ops["start"].OK || !info.Capabilities.Ops["stop"].OK {
		t.Fatalf("running web: %+v", info)
	}
	if why := info.Capabilities.Ops["reload"]; why.OK || why.Reason.Key == "" {
		t.Fatalf("reload of a unit without ExecReload: %+v", why)
	}
	calls := len(w.Units.CallLog())
	if err := w.As("bob", api.OpServiceStart, api.NameParams{Name: "web"}, nil); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("start while running: %v", err)
	}
	if err := w.As("bob", api.OpServiceReload, api.NameParams{Name: "web"}, nil); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("reload without ExecReload: %v", err)
	}
	if got := w.Units.CallLog()[calls:]; len(got) != 0 {
		t.Fatalf("a refused action reached the machine: %v", got)
	}
	w.Must("bob", api.OpServiceStop, api.NameParams{Name: "web"}, nil)
	if err := w.As("bob", api.OpServiceStop, api.NameParams{Name: "web"}, nil); world.Code(err) != api.CodeUnsupported {
		t.Fatalf("stop while stopped: %v", err)
	}
	w.Must("bob", api.OpServiceStart, api.NameParams{Name: "web"}, nil)
	if unitActive(w, "web.service") != "active" {
		t.Fatal("start did not start")
	}
}

// service.reload reaches a unit that has a reload command (an adopted
// vendor unit here); service.stats samples the running service.
func TestReloadAndStats(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	_ = w.Files.WriteFile("/etc/systemd/system/legacy.service", []byte("[Service]\nExecStart=/usr/bin/legacy\nExecReload=/bin/kill -HUP $MAINPID\n"), 0o644, 0, 0)
	_ = w.Files.EnsureDir("/aircreach/services/legacy", 0o2770, 0, 1000)
	if err := create(w, "alice", "legacy", nil); err != nil {
		t.Fatal(err)
	}
	adopt(t, w, "legacy.service", "legacy")
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "legacy"}, nil)
	if unitActive(w, "legacy.service") != "active" {
		w.Must("alice", api.OpServiceStart, api.NameParams{Name: "legacy"}, nil)
	}
	w.Must("alice", api.OpServiceReload, api.NameParams{Name: "legacy"}, nil)
	if !slices.Contains(w.Units.CallLog(), "reload legacy.service") {
		t.Fatalf("no reload sent: %v", w.Units.CallLog())
	}
	var s api.Sample
	w.Must("alice", api.OpServiceStats, api.NameParams{Name: "legacy"}, &s)
	if s.CPUNanos <= 0 || s.MemBytes <= 0 || s.Pids != 1 || s.NetRx != -1 || s.At == 0 {
		t.Fatalf("sample %+v", s)
	}
}

// service.logs pages the journal by cursor: the tail answers the last
// lines and a cursor; asked again with it, only what came since.
func TestLogsCursor(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.*")
	installed(t, w, "web")
	w.UnitFiles.Journal["web.service"] = []string{"one", "two", "three"}
	var first api.LogsResult
	w.Must("bob", api.OpServiceLogs, api.ServiceLogsParams{Name: "web", Tail: 2}, &first)
	if len(first.Lines) != 2 || first.Lines[0].Text != "two" || first.Cursor == "" || first.Cut {
		t.Fatalf("tail: %+v", first)
	}
	w.UnitFiles.Journal["web.service"] = append(w.UnitFiles.Journal["web.service"], "four")
	var next api.LogsResult
	w.Must("bob", api.OpServiceLogs, api.ServiceLogsParams{Name: "web", Cursor: first.Cursor}, &next)
	if len(next.Lines) != 1 || next.Lines[0].Text != "four" || next.Cursor == first.Cursor {
		t.Fatalf("since the cursor: %+v", next)
	}
	var none api.LogsResult
	w.Must("bob", api.OpServiceLogs, api.ServiceLogsParams{Name: "web", Cursor: next.Cursor}, &none)
	if len(none.Lines) != 0 || none.Cursor != next.Cursor {
		t.Fatalf("nothing new: %+v", none)
	}
	if err := w.As("bob", api.OpServiceLogs, api.ServiceLogsParams{Name: "web", Cursor: "bogus"}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("malformed cursor: %v", err)
	}
}

// service.candidates lists the units with the service that claims each
// (airctl's own blocked); an adoption needs a dry run's preview, and a preview goes
// stale when the record changes.
func TestCandidatesAndAdoptPreview(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	_ = w.Files.WriteFile("/etc/systemd/system/legacy.service", []byte("[Service]\nExecStart=/usr/bin/legacy\n"), 0o644, 0, 0)
	_ = w.Files.EnsureDir("/aircreach/services/legacy", 0o2770, 0, 1000)
	w.Permit("bob", "service.*")
	installed(t, w, "web")
	var c api.CandidatesResult
	w.Must("alice", api.OpServiceCandidates, api.Empty{}, &c)
	find := func(unit string) (api.Candidate, bool) {
		i := slices.IndexFunc(c.Candidates, func(x api.Candidate) bool { return x.Ref.Systemd != nil && x.Ref.Systemd.Unit == unit })
		if i < 0 {
			return api.Candidate{}, false
		}
		return c.Candidates[i], true
	}
	if l, ok := find("legacy.service"); !ok || l.Blocked.Key != "" || l.Source != "unit" {
		t.Fatalf("legacy: %+v %v", l, ok)
	}
	if own, ok := find("web.service"); !ok || own.Service != "web" {
		t.Fatalf("a service's own unit names its service: %+v %v", own, ok)
	}
	if own, ok := find(install.DefaultAgentUnit); ok && own.Blocked.Key == "" {
		t.Fatalf("airctl's unit adoptable: %+v", own)
	}
	if err := w.As("bob", api.OpServiceCandidates, api.Empty{}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("candidates for a non-admin: %v", err)
	}

	if err := create(w, "alice", "legacy", nil); err != nil {
		t.Fatal(err)
	}
	p := api.ServiceAdoptParams{Source: "unit", Ref: sdRef("legacy.service"), Name: "legacy"}
	if err := w.As("alice", api.OpServiceAdopt, p, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("adopt without a preview: %v", err)
	}
	p.DryRun = true
	var dry api.ServiceAdoptResult
	w.Must("alice", api.OpServiceAdopt, p, &dry)
	if dry.Preview == "" || dry.OpID != "" || dry.Spec.Runtime.Systemd == nil || dry.Spec.Runtime.Systemd.Unit.Name != "legacy.service" {
		t.Fatalf("dry run: %+v", dry)
	}
	p.DryRun, p.Preview = false, "0"+dry.Preview[1:]
	if err := w.As("alice", api.OpServiceAdopt, p, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("adopt with another preview: %v", err)
	}
	if err := update(t, w, "alice", "legacy", func(s *api.ServiceSpec) { s.Description = "changed" }); err != nil {
		t.Fatal(err)
	}
	p.Preview = dry.Preview
	if err := w.As("alice", api.OpServiceAdopt, p, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("adopt with a stale preview: %v", err)
	}
	adopt(t, w, "legacy.service", "legacy")
	if r := show(t, w, "alice", "legacy"); r.Info.Origin != "adopted" {
		t.Fatalf("after adopt: %+v", r)
	}
}
