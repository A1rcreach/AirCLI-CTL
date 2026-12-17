package monitor

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
)

func rec(kind, name string, mut func(*machine.Service)) machine.Service {
	r := machine.Service{Name: name, Kind: kind}
	if mut != nil {
		mut(&r)
	}
	return r
}

func TestClassify(t *testing.T) {
	recs := []machine.Service{rec("server", "a", nil), rec("server", "x", func(s *machine.Service) { s.Monitor.Paths = []string{"/r/workspace/shared"} })}
	got := Classify([]Item{
		{Path: "/r/server", Name: "server", IsDir: true},
		{Path: "/r/.airctl", Name: ".airctl", IsDir: true},
		{Path: "/r/stray", Name: "stray"},
		{Path: "/r/server/a", Kind: "server", Name: "a", IsDir: true},
		{Path: "/r/server/b", Kind: "server", Name: "b", IsDir: true},
		{Path: "/r/workspace/shared", Kind: "workspace", Name: "shared", IsDir: true},
	}, recs, "/r")
	want := map[string]Category{"/r/server": Ignored, "/r/.airctl": System, "/r/stray": External,
		"/r/server/a": Service, "/r/server/b": External, "/r/workspace/shared": Service}
	for _, it := range got {
		if want[it.Path] != it.Category {
			t.Errorf("%s: %s, want %s", it.Path, it.Category, want[it.Path])
		}
	}
	if len(ExternalFindings(got)) != 2 {
		t.Fatal("unregistered findings")
	}
}

func TestExternalDeps(t *testing.T) {
	it := Item{Path: "/r/server/a", Service: "a"}
	spec := &machine.Service{Monitor: machine.Monitor{Paths: []string{"/opt/a"}, ExternalDeps: []string{"/srv/data"}}}
	deps := ExternalDeps(it, []ObservedPath{
		{Path: "/r/server/a/bin", Source: FromExe}, {Path: "/usr/lib/x.so", Source: FromFD}, {Path: "/opt/a/conf", Source: FromFD},
		{Path: "/srv/data/x", Source: FromFD}, {Path: "/srv/other", Source: FromFD}, {Path: "/srv/other", Source: FromFD},
		{Path: "socket:[1]", Source: FromFD}, {Path: "/tmp/x", Source: FromFD},
		{Path: "/r/.airctl/secrets/services/a/1.cred", Source: FromFD}, {Path: "/r/.airctl/bin/airctl-1.0.0", Source: FromExe},
	}, spec, "/r")
	if len(deps) != 2 || deps[0].Path != "/srv/data/x" || !deps[0].Declared || deps[1].Path != "/srv/other" || deps[1].Declared {
		t.Fatalf("%+v", deps)
	}
	fs := DepFindings(deps)
	if fs[0].Severity != SevInfo || fs[1].Severity != SevWarn {
		t.Fatalf("%+v", fs)
	}
}

func TestEntryFindingsAndKeys(t *testing.T) {
	it := Item{Path: "/r/server/a"}
	if f := EntryFindings(it, Entry{Path: "/r/server/a/l", Type: TypeLink, LinkTarget: "../../../etc/shadow"}); len(f) != 1 || f[0].Kind != KindSymlinkEscape {
		t.Fatalf("%+v", f)
	}
	if f := EntryFindings(it, Entry{Path: "/r/server/a/l", Type: TypeLink, LinkTarget: "data/x"}); len(f) != 0 {
		t.Fatalf("inside link: %+v", f)
	}
	if f := EntryFindings(it, Entry{Path: "/r/server/a/w", Type: TypeFile, Mode: 0o666}); len(f) != 1 || f[0].Kind != KindWorldWritable {
		t.Fatalf("%+v", f)
	}
	if f := EntryFindings(it, Entry{Path: "/r/server/a/t", Type: TypeDir, Mode: 0o1777}); len(f) != 0 {
		t.Fatalf("sticky dir: %+v", f)
	}
	if Key(KindExternal, "s", "a  b") != Key(KindExternal, "s", "a b") || Key(KindExternal, "s", "a") == Key(KindExternalDep, "s", "a") {
		t.Fatal("key normalization")
	}
}

func TestUnitAndListenerFindings(t *testing.T) {
	recs := []machine.Service{rec("server", "a", func(s *machine.Service) {
		s.Ref = machine.Ref{Kind: machine.RuntimeSystemd, Systemd: &machine.SystemdRef{Unit: "a.service"}}
	})}
	fs := UnitFindings([]UnitRef{
		{Name: "a.service", WorkingDir: "/r/server/a"},
		{Name: "rogue.service", ExecStart: []string{"/r/workspace/z/run"}},
		{Name: "cron.service", ExecStart: []string{"/usr/sbin/cron"}},
		// AirCreach's own units run its binary from its own tree
		{Name: "airctld.service", FragmentPath: "/etc/systemd/system/airctld.service", ExecStart: []string{"/r/.airctl/bin/airctl-1.0.1", "daemon"}},
		{Name: "airctl.service", ExecStart: []string{"/r/.airctl/bin/airctl-1.0.1", "ctl-service"}},
	}, recs, "/r")
	if len(fs) != 1 || fs[0].Subject != "rogue.service" {
		t.Fatalf("%+v", fs)
	}
	ls := ListenerFindings([]StrayListener{{Port: 80, Path: "/r/server/a/bin"}, {Port: 81, Path: "/r/workspace/z/bin"},
		// the control service and the gateway program it supervises
		{Port: 320, Path: "/r/.airctl/bin/airctl-1.0.1"}, {Port: 38503, Path: "/r/.airctl/programs/gateway"}}, recs, "/r")
	if len(ls) != 1 || ls[0].Subject != "/r/workspace/z/bin" {
		t.Fatalf("%+v", ls)
	}
}

// OwnPath covers AirCreach's own top-level directories, nothing beside
// them (a sibling sharing the prefix included).
func TestOwnPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/r/.airctl": true, "/r/.airctl/etc/config.json": true, "/r/.airctl/programs/gateway": true, "/r/.airctl/backups/services/a/x.tar": true,
		"/r/backups/a/x.tar": false,
		"/r/.airctlx":        false, "/r/server/a": false, "/r": false, "/other/.airctl/bin/airctl-1": false,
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
