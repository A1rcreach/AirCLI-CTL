package e2e_test

import (
	"context"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

func scan(t *testing.T, w *world.World) api.MonitorScanInfo {
	t.Helper()
	var r api.MonitorScanInfo
	w.Must("alice", api.OpServiceMonitorScan, api.MonitorScanParams{All: true}, &r)
	return r
}

func items(t *testing.T, w *world.World) api.MonitorItemsResult {
	t.Helper()
	var r api.MonitorItemsResult
	w.Must("alice", api.OpServiceDiscoveryItems, api.MonitorItemsParams{}, &r)
	return r
}

// col is the items of one category.
func col(r api.MonitorItemsResult, c string) []api.MonitorItem {
	var out []api.MonitorItem
	for _, it := range r.Items {
		if it.Category == c {
			out = append(out, it)
		}
	}
	return out
}

func paths(col []api.MonitorItem) string {
	var out []string
	for _, it := range col {
		out = append(out, strings.TrimPrefix(it.Path, world.Root+"/"))
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func findings(t *testing.T, w *world.World, open bool) []api.MonitorFinding {
	t.Helper()
	var r api.MonitorFindingsResult
	w.Must("alice", api.OpServiceMonitorFindings, api.MonitorFindingsParams{Open: open}, &r)
	return r.Findings
}

func finding(fs []api.MonitorFinding, kind, subject string) *api.MonitorFinding {
	for i := range fs {
		if fs[i].Kind == kind && fs[i].Subject == subject {
			return &fs[i]
		}
	}
	return nil
}

// fsSnapshot is every path with its metadata and content.
func fsSnapshot(w *world.World) map[string]string {
	out := map[string]string{}
	for p := range w.Files.M {
		data, info, err := w.Files.ReadFile(p, 1<<20)
		if err != nil {
			st, _ := w.Files.Stat(p)
			out[p] = strings.Join([]string{"dir", string(rune(st.Mode)), string(rune(st.UID)), string(rune(st.GID))}, "|")
			continue
		}
		out[p] = strings.Join([]string{string(data), string(rune(info.Mode)), string(rune(info.UID)), string(rune(info.GID))}, "|")
	}
	return out
}

// Monitor acceptance 1, 3, 5, 8: columns, symlink escape without touching
// the target, report-only, one fresh finding over ten scans.
func TestMonitorItemsAndFindings(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := create(w, "alice", "a", nil); err != nil {
		t.Fatal(err)
	}
	_ = w.Files.EnsureDir(world.Root+"/services/b", layout.ServiceMode, 1001, 1001)
	_ = w.Files.WriteFile(world.Root+"/stray.txt", []byte("x"), 0o644, 0, 0)
	w.Tree.Link(world.Root+"/services/a/link", "/etc/shadow")
	before := fsSnapshot(w)
	users, _ := w.Accounts.Users()

	r := scan(t, w)
	if !r.Complete || r.Findings == 0 {
		t.Fatalf("scan %+v", r)
	}
	it := items(t, w)
	if paths(col(it, "service")) != "services/a" || paths(col(it, "unregistered")) != "services/b" {
		t.Fatalf("columns: registered=%s unregistered=%s", paths(col(it, "service")), paths(col(it, "unregistered")))
	}
	var bob api.MonitorItemsResult
	if err := w.As("bob", api.OpServiceDiscoveryItems, api.MonitorItemsParams{}, &bob); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob reads monitor items: %v", err)
	}
	fs := findings(t, w, true)
	if f := finding(fs, "symlink_escape", world.Root+"/services/a/link"); f == nil || !strings.Contains(f.Detail, "/etc/shadow") {
		t.Fatalf("symlink escape missing: %+v", fs)
	}
	if w.Tree.Visited["/etc/shadow"] != 0 {
		t.Fatal("the scan looked at the symlink target")
	}
	if finding(fs, "unregistered", world.Root+"/services/b") == nil {
		t.Fatalf("unregistered findings: %+v", fs)
	}
	// an entry beside the service roots is one layout hint about the root
	if f := finding(fs, "layout", world.Root); f == nil || !strings.Contains(f.Detail, "stray.txt") || f.Severity != "info" {
		t.Fatalf("layout finding: %+v", fs)
	}
	for i := 0; i < 9; i++ {
		scan(t, w)
	}
	if n := countEvents(t, w, "monitor.finding_raised", world.Root+"/services/b"); n != 1 {
		t.Fatalf("finding announced %d times over 10 scans", n)
	}
	// report only: the filesystem and the accounts are untouched, and the
	// unregistered directory is no obstacle to service operations
	after := fsSnapshot(w)
	if len(after) != len(before) {
		t.Fatalf("monitor changed the filesystem: %d → %d entries", len(before), len(after))
	}
	for p, v := range before {
		if after[p] != v {
			t.Fatalf("monitor changed %s", p)
		}
	}
	if users2, _ := w.Accounts.Users(); len(users2) != len(users) {
		t.Fatal("monitor changed accounts")
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "a"}, nil)

	// gone for two complete full scans → resolved
	_ = w.Files.RemoveTree(world.Root + "/services/b")
	scan(t, w)
	if finding(findings(t, w, true), "unregistered", world.Root+"/services/b") == nil {
		t.Fatal("resolved after one scan")
	}
	scan(t, w)
	if finding(findings(t, w, true), "unregistered", world.Root+"/services/b") != nil {
		t.Fatal("not resolved after two scans")
	}
	if f := finding(findings(t, w, false), "unregistered", world.Root+"/services/b"); f == nil || f.ResolvedAt == 0 {
		t.Fatalf("resolved finding not kept: %+v", f)
	}
	if paths(col(items(t, w), "unregistered")) != "" {
		t.Fatal("removed item still listed")
	}
}

// A scan bounded by a scope is mode scoped: it sees what its scope
// covers and resolves nothing outside it (only a full scan's absences
// count), neither does it mark unseen items gone; the default scope is
// the managed roots; a scope naming nothing there is refused.
func TestMonitorScopedScan(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	for _, n := range []string{"b", "c"} {
		_ = w.Files.EnsureDir(world.Root+"/services/"+n, layout.ServiceMode, 1001, 1001)
	}
	scan(t, w)
	if paths(col(items(t, w), "unregistered")) != "services/b,services/c" {
		t.Fatalf("full: %s", paths(col(items(t, w), "unregistered")))
	}
	_ = w.Files.RemoveTree(world.Root + "/services/c")
	for i := 0; i < 2; i++ {
		var r api.MonitorScanInfo
		w.Must("alice", api.OpServiceMonitorScan, api.MonitorScanParams{Path: world.Root + "/services/b", Runtimes: []string{"docker"}}, &r)
		if r.Mode != "scoped" || r.Findings != 1 { // services/b only
			t.Fatalf("scoped scan %+v", r)
		}
	}
	if finding(findings(t, w, true), "unregistered", world.Root+"/services/c") == nil || paths(col(items(t, w), "unregistered")) != "services/b,services/c" {
		t.Fatal("a scoped scan resolved what it did not look at")
	}
	var def api.MonitorScanInfo
	w.Must("alice", api.OpServiceMonitorScan, api.MonitorScanParams{}, &def)
	if def.Mode != "scoped" || def.Findings == 0 {
		t.Fatalf("default scan %+v", def)
	}
	for _, bad := range []api.MonitorScanParams{{Roots: []string{"nope"}}, {Runtimes: []string{"vm"}}, {Path: "rel"}, {All: true, Path: world.Root}} {
		if err := w.As("alice", api.OpServiceMonitorScan, bad, nil); world.Code(err) != api.CodeInvalid {
			t.Fatalf("%+v: %v", bad, err)
		}
	}
	scan(t, w)
	scan(t, w)
	if finding(findings(t, w, true), "unregistered", world.Root+"/services/c") != nil {
		t.Fatal("full scans did not resolve")
	}
}

// Monitor acceptance 2: a tree event lists a new entry within 2s; with
// only overflows, the full scan finds it.
func TestMonitorTreeEventsAndOverflow(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	m := w.App.Scheduler.Monitor
	m.Debounce = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	wait := func(want string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(paths(col(items(t, w), "unregistered")), want) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("%s not listed within 2s", want)
	}
	_ = w.Files.EnsureDir(world.Root+"/services/c", layout.ServiceMode, 0, 0)
	w.Watcher.C <- spi.TreeEvent{Path: world.Root + "/services/c", Op: spi.TreeCreate}
	wait("services/c")
	_ = w.Files.EnsureDir(world.Root+"/services/d", layout.ServiceMode, 0, 0)
	w.Watcher.C <- spi.TreeEvent{Path: world.Root, Op: spi.TreeOverflow}
	wait("services/d")
}

// Monitor acceptance 4: an fd outside the service is an external
// dependency until declared.
func TestMonitorExternalDependency(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := create(w, "alice", "a", nil); err != nil {
		t.Fatal(err)
	}
	w.Procs.Extra = []spi.ProcessInfo{{PID: 900, UID: 1001}}
	w.Procs.Links = map[uint32][]spi.ProcessPath{900: {
		{Path: world.Root + "/services/a", Source: spi.PathCwd, Detail: "cwd"},
		{Path: "/usr/bin/python3", Source: spi.PathExe, Detail: "exe"},
		{Path: "/srv/data/x", Source: spi.PathFD, Detail: "fd 7"},
	}}
	scan(t, w)
	f := finding(findings(t, w, true), "external_dep", world.Root+"/services/a -> /srv/data/x")
	if f == nil || f.Severity != "warning" || f.Declared || !strings.Contains(f.Detail, "/srv/data/x via process.fd") {
		t.Fatalf("external dependency: %+v", findings(t, w, true))
	}
	for _, x := range findings(t, w, true) {
		if strings.Contains(x.Detail, "/usr/bin/python3") {
			t.Fatalf("system path reported: %+v", x)
		}
	}
	if err := updateMon(t, w, "alice", "a", api.ServiceMonitorConfig{Paths: nil, ExternalDeps: []string{"/srv/data"}}); err != nil {
		t.Fatal(err)
	}
	scan(t, w)
	f = finding(findings(t, w, true), "external_dep", world.Root+"/services/a -> /srv/data/x")
	if f == nil || f.Severity != "info" || !f.Declared {
		t.Fatalf("declared dependency: %+v", f)
	}
}

// Monitor acceptance 6: pass / fail (port) / warn (undeclared dependency).
func TestMonitorCheck(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.App.Scheduler.Monitor.Sleep = func(context.Context, time.Duration) error { return nil }
	w.Permit("bob", "service.*", "service.monitor.check")
	if err := create(w, "bob", "web", func(s *api.ServiceSpec) { s.ListenPorts = []int{8080} }); err != nil {
		t.Fatal(err)
	}
	w.Must("bob", api.OpServiceInstall, api.NameParams{Name: "web"}, nil)
	check := func() api.MonitorCheckResult {
		t.Helper()
		var r api.MonitorCheckResult
		w.Must("bob", api.OpServiceMonitorCheck, api.MonitorCheckParams{Name: "web"}, &r)
		return r
	}
	if r := check(); r.Status != "fail" {
		t.Fatalf("port not listening must fail: %+v", r)
	}
	w.Procs.Listen = []spi.Listener{{Port: 8080, PID: 9, UID: 1001, Unit: "web.service"}}
	if r := check(); r.Status != "pass" {
		t.Fatalf("healthy service: %+v", r)
	}
	st, _ := w.Units.Status(context.Background(), "web.service")
	w.Procs.Links = map[uint32][]spi.ProcessPath{st.MainPID: {{Path: "/srv/data/x", Source: spi.PathFD, Detail: "fd 3"}}}
	if r := check(); r.Status != "warning" {
		t.Fatalf("undeclared dependency must warn: %+v", r)
	}
}

// Monitor acceptance 7: a scan that hits its entry budget says so.
func TestMonitorScanBudget(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := create(w, "alice", "a", nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		_ = w.Files.WriteFile(world.Root+"/services/a/f"+string(rune('a'+i%26))+string(rune('a'+i/26)), nil, 0o640, 0, 0)
	}
	w.App.Scheduler.Monitor.Limits = spi.ScanLimits{MaxEntries: 10}
	if r := scan(t, w); r.Complete || r.Entries > 10 {
		t.Fatalf("budget: %+v", r)
	}
}

// AirCreach's own tree is never a finding: its units (host agent, control
// service) run its binary from <root>/.airctl/bin, its control service and
// the gateway program it supervises listen from there, and processes may
// hold files of its state. A unit or listener of nobody's below the root
// still is one.
func TestMonitorIgnoresOwnTree(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	l := layout.Layout{Root: world.Root}
	bin := l.Binary("1.0.1")
	for unit, text := range map[string]string{
		"airctld.service":     "[Service]\nExecStart=" + bin + " daemon --config " + l.Config() + "\n",
		"airctl.service":      "[Service]\nExecStart=" + bin + " ctl-service --config " + l.CTLServiceConfig() + "\n",
		"stray-agent.service": "[Service]\nExecStart=" + world.Root + "/services/agent/run\n",
	} {
		if err := w.Files.WriteFile("/etc/systemd/system/"+unit, []byte(text), 0o644, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	w.Procs.Extra = []spi.ProcessInfo{{PID: 910, UID: 0}, {PID: 911, UID: 1500}, {PID: 912, UID: 1001}}
	w.Procs.Links = map[uint32][]spi.ProcessPath{
		910: {{Path: bin, Source: spi.PathExe, Detail: "exe"}, {Path: l.DB(), Source: spi.PathFD, Detail: "fd 5"}},
		911: {{Path: l.GatewayProgram(), Source: spi.PathExe, Detail: "exe"}, {Path: l.Etc(), Source: spi.PathCwd, Detail: "cwd"}},
		912: {{Path: world.Root + "/services/agent/run", Source: spi.PathExe, Detail: "exe"}},
	}
	w.Procs.Listen = []spi.Listener{{Port: 320, PID: 911, UID: 1500, Unit: "airctl.service"}, {Port: 7446, PID: 910, UID: 0, Unit: "airctld.service"},
		{Port: 9000, PID: 912, UID: 1001, Unit: "stray-agent.service"}}
	scan(t, w)
	fs := findings(t, w, true)
	for _, f := range fs {
		if strings.Contains(f.Subject, layout.OwnName) || strings.Contains(f.Detail, layout.OwnName) || strings.HasPrefix(f.Subject, "airctl") {
			t.Errorf("AirCreach's own tree reported: %+v", f)
		}
	}
	if finding(fs, "external_unit", "stray-agent.service") == nil || finding(fs, "stray_listener", world.Root+"/services/agent/run") == nil {
		t.Fatalf("stray unit and listener: %+v", fs)
	}
}
