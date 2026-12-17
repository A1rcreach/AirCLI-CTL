package monitor

import (
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/discovery"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

func rec(home, name string, mut func(*machine.Service)) machine.Service {
	r := machine.Service{Name: name, Home: home, Origin: runtimes.OriginManaged}
	if mut != nil {
		mut(&r)
	}
	return r
}

// Items maps every rule to its category, and only unregistered items
// are reported.
func TestItemsAndUnregistered(t *testing.T) {
	l := layout.Layout{Root: "/r"}
	recs := []machine.Service{rec("services", "a", nil)}
	res := discovery.Resolve(discovery.Input{Root: "/r", Roots: layout.DefaultRoots(l), Services: recs, Entries: []discovery.Entry{
		{Root: "services", Rel: "a", Path: "/r/services/a", IsDir: true},
		{Root: "services", Rel: "b", Path: "/r/services/b", IsDir: true},
		{Root: "services", Rel: ".cache", Path: "/r/services/.cache", IsDir: true},
		{Root: "services", Rel: "notes.md", Path: "/r/services/notes.md"},
	}})
	want := map[string]Category{"/r/services/a": Service, "/r/services/b": Unregistered, "/r/services/.cache": Ignored, "/r/services/notes.md": Ignored}
	items := Items(res.Dirs)
	for _, it := range items {
		if want[it.Path] != it.Category {
			t.Errorf("%s: %s, want %s", it.Path, it.Category, want[it.Path])
		}
	}
	fs := UnregisteredFindings(items)
	if len(fs) != 1 || fs[0].Subject != "/r/services/b" || fs[0].Severity != SevWarn {
		t.Fatalf("%+v", fs)
	}
}

// Entries directly under the root give one layout hint, not a finding
// each; AirCreach's own directory and the service roots never count.
func TestLayoutFinding(t *testing.T) {
	roots := layout.NewCatalog(layout.DefaultRoots(layout.Layout{Root: "/r"}))
	if fs := LayoutFinding("/r", []string{"/r/.airctl", "/r/services", "/r/.hidden"}, roots); len(fs) != 0 {
		t.Fatalf("clean root: %+v", fs)
	}
	fs := LayoutFinding("/r", []string{"/r/.airctl", "/r/services", "/r/server", "/r/workspace", "/r/junk.txt"}, roots)
	if len(fs) != 1 || fs[0].Kind != KindLayout || fs[0].Subject != "/r" || !strings.Contains(fs[0].Detail, "junk.txt, server, workspace") {
		t.Fatalf("%+v", fs)
	}
	again := LayoutFinding("/r", []string{"/r/server"}, roots)
	if again[0].Key != fs[0].Key {
		t.Fatal("the layout hint's key follows its names")
	}
}

func TestExternalDeps(t *testing.T) {
	it := Item{Path: "/r/services/a", Services: []string{"a"}}
	spec := &machine.Service{Monitor: machine.Monitor{Paths: []string{"/opt/a"}, Anchors: []string{"/data/a"}, ExternalDeps: []string{"/srv/data"}}}
	deps := ExternalDeps(it, []ObservedPath{
		{Path: "/r/services/a/bin", Source: FromExe}, {Path: "/usr/lib/x.so", Source: FromFD}, {Path: "/opt/a/conf", Source: FromFD},
		{Path: "/data/a/db", Source: FromFD},
		{Path: "/srv/data/x", Source: FromFD}, {Path: "/srv/other", Source: FromFD}, {Path: "/srv/other", Source: FromFD},
		{Path: "socket:[1]", Source: FromFD}, {Path: "/tmp/x", Source: FromFD},
		{Path: "/r/.airctl/secrets/services/a/1.cred", Source: FromFD}, {Path: "/r/.airctl/bin/airctl-1.0.0", Source: FromExe},
	}, spec, "/r")
	// an anchor attributes a directory but does not excuse a dependency
	if len(deps) != 3 || deps[0].Path != "/data/a/db" || deps[0].Declared || deps[1].Path != "/srv/data/x" || !deps[1].Declared || deps[2].Path != "/srv/other" || deps[2].Declared {
		t.Fatalf("%+v", deps)
	}
	deps = deps[1:]
	fs := DepFindings(deps)
	if fs[0].Severity != SevInfo || fs[1].Severity != SevWarn || fs[0].Key == fs[1].Key {
		t.Fatalf("%+v", fs)
	}
	// a service without a directory: only its declared paths are its own
	deps = ExternalDeps(Item{Services: []string{"c"}}, []ObservedPath{{Path: "/opt/a/x", Source: FromFD}, {Path: "/r/services/a/x", Source: FromFD}}, spec, "/r")
	if len(deps) != 1 || deps[0].Path != "/r/services/a/x" {
		t.Fatalf("dirless: %+v", deps)
	}
}

func TestEntryFindingsAndKeys(t *testing.T) {
	it := Item{Path: "/r/services/a"}
	if f := EntryFindings(it, Entry{Path: "/r/services/a/l", Type: TypeLink, LinkTarget: "../../../etc/shadow"}); len(f) != 1 || f[0].Kind != KindSymlinkEscape {
		t.Fatalf("%+v", f)
	}
	if f := EntryFindings(it, Entry{Path: "/r/services/a/l", Type: TypeLink, LinkTarget: "data/x"}); len(f) != 0 {
		t.Fatalf("inside link: %+v", f)
	}
	if f := EntryFindings(it, Entry{Path: "/r/services/a/w", Type: TypeFile, Mode: 0o666}); len(f) != 1 || f[0].Kind != KindWorldWritable {
		t.Fatalf("%+v", f)
	}
	if f := EntryFindings(it, Entry{Path: "/r/services/a/t", Type: TypeDir, Mode: 0o1777}); len(f) != 0 {
		t.Fatalf("sticky dir: %+v", f)
	}
	// the key is the kind and the subject: a reworded detail is the same finding
	a := newFinding(KindUnregistered, "/r/services/b", "one text", SevWarn)
	b := newFinding(KindUnregistered, "/r/services/b", "another text", SevInfo)
	if a.Key != b.Key || Key(KindUnregistered, "s") == Key(KindExternalDep, "s") {
		t.Fatal("key")
	}
}

func TestUnitAndListenerFindings(t *testing.T) {
	recs := []machine.Service{rec("services", "a", func(s *machine.Service) {
		s.Ref = machine.Ref{Kind: runtimes.Systemd, Systemd: &machine.SystemdRef{Unit: "a.service"}}
	}), {Name: "gw", Origin: runtimes.OriginRegistered, Monitor: machine.Monitor{Anchors: []string{"/r/services/gw"}}}}
	fs := UnitFindings([]UnitRef{
		{Name: "a.service", WorkingDir: "/r/services/a"},
		{Name: "rogue.service", ExecStart: []string{"/r/services/z/run"}},
		{Name: "cron.service", ExecStart: []string{"/usr/sbin/cron"}},
		// AirCreach's own units run its binary from its own tree
		{Name: "airctld.service", FragmentPath: "/etc/systemd/system/airctld.service", ExecStart: []string{"/r/.airctl/bin/airctl-1.0.1", "daemon"}},
		{Name: "airctl.service", ExecStart: []string{"/r/.airctl/bin/airctl-1.0.1", "ctl-service"}},
	}, recs, "/r")
	if len(fs) != 1 || fs[0].Subject != "rogue.service" {
		t.Fatalf("%+v", fs)
	}
	ls := ListenerFindings([]StrayListener{{Port: 80, Path: "/r/services/a/bin"}, {Port: 81, Path: "/r/services/z/bin"}, {Port: 82, Path: "/r/services/z/bin"},
		{Port: 443, Path: "/r/services/gw/server"},
		// the control service and the gateway program it supervises
		{Port: 320, Path: "/r/.airctl/bin/airctl-1.0.1"}, {Port: 38503, Path: "/r/.airctl/programs/gateway"}}, recs, "/r", layout.NewCatalog(layout.DefaultRoots(layout.Layout{Root: "/r"})))
	if len(ls) != 1 || ls[0].Subject != "/r/services/z/bin" || !strings.Contains(ls[0].Detail, "81, 82") {
		t.Fatalf("%+v", ls)
	}
}

// OwnPath covers AirCreach's own top-level directories, nothing beside
// them (a sibling sharing the prefix included).
func TestOwnPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/r/.airctl": true, "/r/.airctl/etc/config.json": true, "/r/.airctl/programs/gateway": true, "/r/.airctl/backups/services/a/x.tar": true,
		"/r/backups/a/x.tar": false,
		"/r/.airctlx":        false, "/r/services/a": false, "/r": false, "/other/.airctl/bin/airctl-1": false,
	} {
		if OwnPath(p, "/r") != want {
			t.Errorf("%s: %v", p, !want)
		}
	}
}

func TestJudge(t *testing.T) {
	base := CheckInput{Service: "a", Present: true, Active: true, Ports: []int{80}, Listening: map[int]bool{80: true}}
	if r := Judge(base); r.Status != Pass {
		t.Fatalf("%+v", r)
	}
	in := base
	in.Listening = map[int]bool{}
	if Judge(in).Status != Fail {
		t.Fatal("port")
	}
	in = base
	in.RestartsAfter = 1
	if Judge(in).Status != Fail {
		t.Fatal("restart")
	}
	in = base
	in.Undeclared = []ExternalDep{{Path: "/srv"}}
	if Judge(in).Status != Warn {
		t.Fatal("dep")
	}
	in = base
	in.Paths = []PathState{{Path: "/x"}}
	if Judge(in).Status != Fail {
		t.Fatal("missing path")
	}
	if Judge(CheckInput{Service: "a"}).Status != Fail {
		t.Fatal("absent")
	}
}

func TestPathFindingsOwner(t *testing.T) {
	ps := []PathState{{Path: "/x", Exists: true, UID: 1, GID: 1}}
	if fs := PathFindings("s", ps, -1, -1); len(fs) != 0 {
		t.Fatalf("unset: %+v", fs)
	}
	if fs := PathFindings("s", ps, 0, -1); len(fs) != 1 || fs[0].Kind != KindOwnerMismatch {
		t.Fatalf("root want vs uid1: %+v", fs)
	}
	if fs := PathFindings("s", ps, 1, 1); len(fs) != 0 {
		t.Fatalf("match: %+v", fs)
	}
	if fs := PathFindings("s", []PathState{{Path: "/y"}}, 1, 1); len(fs) != 1 || fs[0].Kind != KindPathMissing {
		t.Fatalf("missing: %+v", fs)
	}
}
