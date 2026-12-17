package reconcile

import (
	"strings"
	"testing"
)

func target() Target {
	return Target{Name: "web", Origin: OriginManaged, Unit: "web.service", Revision: 3, Rendered: true,
		UnitDigest: "aaaaaaaaaaaaaaaa", ExecStart: []string{"/aircreach/services/web/run", "--port", "8080"},
		User: "ops", Group: "ops", UID: 1001, GID: 1001, Plain: true,
		Desired: Desired{State: RunRunning, Enabled: ptr(true), Policy: PolicyReport},
		Ports:   []int{8080}}
}

func observed() Observed {
	return Observed{LoadState: "loaded", ActiveState: "active", SubState: "running", UnitFileState: "enabled",
		UnitFile: FilePresent, UnitDigest: "aaaaaaaaaaaaaaaa", ExecStart: []string{"/aircreach/services/web/run", "--port", "8080"},
		User: "ops", Group: "ops", MainPID: 4242, Process: &Process{PID: 4242, UID: 1001, GID: 1001, Unit: "web.service"},
		Listeners: map[int][]Owner{8080: {{PID: 4242, UID: 1001, Unit: "web.service"}}}}
}

// want is one expected drift item: field, action, risk, permit, blocked?
type want struct {
	field, action, risk, permit string
	blocked                     bool
}

func TestDiff(t *testing.T) {
	cases := []struct {
		name string
		t    func(*Target)
		o    func(*Observed)
		want []want
	}{
		{"in sync", nil, nil, nil},
		{"depends_on is a note: never drift", nil, func(o *Observed) {}, nil},
		{"stopped outside airctl", nil, func(o *Observed) {
			o.ActiveState, o.SubState, o.Process, o.Listeners = "inactive", "dead", nil, nil
		}, []want{{"state", ActStart, RiskLow, PermitReport, false}, {"port:8080", ActInvestigate, RiskMedium, PermitReport, false}}},
		{"stopped, policy auto", func(t *Target) { t.Desired.Policy = PolicyAuto; t.Ports = nil },
			func(o *Observed) { o.ActiveState, o.SubState, o.Process = "inactive", "dead", nil },
			[]want{{"state", ActStart, RiskLow, PermitAuto, false}}},
		{"stopped, policy auto, not plain", func(t *Target) {
			t.Desired.Policy, t.Plain, t.Ports = PolicyAuto, false, nil
		}, func(o *Observed) { o.ActiveState, o.Process = "inactive", nil },
			[]want{{"state", ActStart, RiskLow, PermitApply, false}}},
		{"failed is medium and never auto", func(t *Target) { t.Desired.Policy = PolicyAuto; t.Ports = nil },
			func(o *Observed) { o.ActiveState, o.SubState, o.Process = "failed", "failed", nil },
			[]want{{"state", ActStart, RiskMedium, PermitApply, false}}},
		{"transitional states are not drift", nil, func(o *Observed) { o.ActiveState = "activating" }, nil},
		{"running but desired stopped", func(t *Target) { t.Desired.State = RunStopped; t.Desired.Policy = PolicyAuto },
			nil, []want{{"state", ActStop, RiskMedium, PermitApply, false}}},
		{"disabled outside airctl, auto", func(t *Target) { t.Desired.Policy = PolicyAuto }, func(o *Observed) { o.UnitFileState = "disabled" },
			[]want{{"enabled", ActEnable, RiskLow, PermitAuto, false}}},
		{"enabled but desired disabled", func(t *Target) { t.Desired.Enabled = ptr(false); t.Desired.Policy = PolicyApply },
			nil, []want{{"enabled", ActDisable, RiskLow, PermitApply, false}}},
		{"masked", nil, func(o *Observed) { o.UnitFileState = "masked" }, []want{{"enabled", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"static cannot be enabled", nil, func(o *Observed) { o.UnitFileState = "static" }, []want{{"enabled", ActInvestigate, RiskMedium, PermitReport, false}}},
		{"unit file missing", nil, func(o *Observed) { o.UnitFile = FileMissing }, []want{{"unit.file", ActReinstall, RiskHigh, PermitReport, false}}},
		{"unit file unreadable", nil, func(o *Observed) { o.UnitFile = FileUnreadable }, []want{{"unit.file", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"unit file modified", nil, func(o *Observed) { o.UnitDigest = "bbbbbbbbbbbbbbbb" }, []want{{"unit.file", ActReinstall, RiskHigh, PermitReport, false}}},
		{"stale render (contract or secret version)", func(t *Target) { t.RenderDigest = "cccccccccccccccc" }, nil, []want{{"unit.render", ActReinstall, RiskMedium, PermitReport, false}}},
		{"unit load error", nil, func(o *Observed) { o.LoadState = "bad-setting" }, []want{{"unit.load", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"drop-in override", nil, func(o *Observed) { o.DropIns = []string{"/etc/systemd/system/web.d/x.conf"} },
			[]want{{"unit.dropins", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"exec_start changed", nil, func(o *Observed) { o.ExecStart = []string{"/bin/evil"} },
			[]want{{"exec_start", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"configured user differs", func(t *Target) { t.Desired.Policy = PolicyAuto }, func(o *Observed) { o.User, o.Group = "alice", "alice" },
			[]want{{"run_as.user", ActInvestigate, RiskHigh, PermitReport, false}, {"run_as.group", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"User= unset means root", nil, func(o *Observed) { o.User = "" }, []want{{"run_as.user", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"process runs as another uid", nil, func(o *Observed) { o.Process.UID, o.Process.GID = 0, 0 },
			[]want{{"process.uid", ActInvestigate, RiskHigh, PermitReport, false}, {"process.gid", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"account missing", func(t *Target) { t.UID, t.GID = -1, -1 }, func(o *Observed) { o.Process = nil },
			[]want{{"run_as.account", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"port held by another process", nil, func(o *Observed) {
			o.Listeners = map[int][]Owner{8080: {{PID: 77, UID: 1002, Unit: "other.service"}}}
		}, []want{{"port:8080", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"port held by unknown socket", nil, func(o *Observed) { o.Listeners = map[int][]Owner{8080: {{UID: 0}}} },
			[]want{{"port:8080", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"port shared with a foreign process", nil, func(o *Observed) {
			o.Listeners[8080] = append(o.Listeners[8080], Owner{PID: 9, UID: 0, Unit: "x.service"})
		}, []want{{"port:8080", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"socket activation by systemd is neutral", nil, func(o *Observed) {
			o.Listeners[8080] = append(o.Listeners[8080], Owner{PID: 1, Unit: "init.scope"})
		}, nil},
		{"port not listening", nil, func(o *Observed) { o.Listeners = nil }, []want{{"port:8080", ActInvestigate, RiskMedium, PermitReport, false}}},
		{"high risk blocks start even under auto", func(t *Target) { t.Desired.Policy = PolicyAuto; t.Ports = nil },
			func(o *Observed) { o.ActiveState, o.SubState, o.Process, o.User = "inactive", "dead", nil, "root" },
			[]want{{"run_as.user", ActInvestigate, RiskHigh, PermitReport, false}, {"state", ActStart, RiskLow, PermitReport, true}}},
		{"high risk does not block stop", func(t *Target) { t.Desired.State = RunStopped; t.Desired.Policy = PolicyApply },
			func(o *Observed) { o.DropIns = []string{"/run/systemd/system/web.d/y.conf"} },
			[]want{{"unit.dropins", ActInvestigate, RiskHigh, PermitReport, false}, {"state", ActStop, RiskMedium, PermitApply, false}}},
		{"registration: unit missing, never changed", func(t *Target) {
			*t = Target{Name: "ext", Origin: OriginRegistered, Unit: "ext.service", UID: -1, GID: -1,
				Ports: []int{9000}, Desired: Desired{State: RunRunning, Policy: PolicyReport}}
		}, func(o *Observed) { *o = Observed{LoadState: "not-found"} },
			[]want{{"unit", ActInvestigate, RiskHigh, PermitReport, false}, {"port:9000", ActInvestigate, RiskMedium, PermitReport, false}}},
		{"registration stopped: start is reported only", func(t *Target) {
			*t = Target{Name: "ext", Origin: OriginRegistered, Unit: "ext.service",
				Desired: Desired{State: RunRunning, Policy: PolicyAuto}}
		}, func(o *Observed) { *o = Observed{LoadState: "loaded", ActiveState: "inactive", SubState: "dead"} },
			[]want{{"state", ActStart, RiskLow, PermitReport, false}}},
		{"container running, any listener", func(t *Target) {
			*t = Target{Name: "web", Origin: OriginRegistered, Object: "web", ObjectKind: "container", Ports: []int{9001}, Desired: Desired{State: RunRunning, Policy: PolicyAuto}}
		}, func(o *Observed) {
			*o = Observed{Phase: "running", Listeners: map[int][]Owner{9001: {{PID: 5, Unit: "docker.service"}}}}
		}, nil},
		{"registered container failed: start, reported only", func(t *Target) {
			*t = Target{Name: "web", Origin: OriginRegistered, Object: "web", ObjectKind: "container", Desired: Desired{State: RunRunning, Policy: PolicyAuto}}
		}, func(o *Observed) { *o = Observed{Phase: "failed", Reason: "exited with code 1"} },
			[]want{{"state", ActStart, RiskMedium, PermitReport, false}}},
		{"adopted container stopped: an admin may start it", func(t *Target) {
			*t = Target{Name: "web", Origin: OriginAdopted, Object: "web", ObjectKind: "container", Identity: "c1", Restart: "always", Desired: Desired{State: RunRunning, Policy: PolicyApply}}
		}, func(o *Observed) { *o = Observed{Phase: "stopped", Restart: "always"} },
			[]want{{"state", ActStart, RiskLow, PermitApply, false}}},
		{"adopted container recreated: a human adopts it again", func(t *Target) {
			*t = Target{Name: "web", Origin: OriginAdopted, Object: "web", ObjectKind: "container", Identity: "c1", Restart: "always", Desired: Desired{State: RunRunning, Policy: PolicyApply}}
		}, func(o *Observed) { *o = Observed{Phase: "absent", Replaced: "c2"} },
			[]want{{"container.id", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"restart policy changed outside airctl", func(t *Target) {
			*t = Target{Name: "web", Origin: OriginAdopted, Object: "web", ObjectKind: "container", Identity: "c1", Restart: "always", Desired: Desired{State: RunRunning, Policy: PolicyApply}}
		}, func(o *Observed) { *o = Observed{Phase: "running", Restart: "no"} },
			[]want{{"restart_policy", ActInvestigate, RiskMedium, PermitReport, false}}},
		{"container unhealthy", func(t *Target) {
			*t = Target{Name: "web", Origin: OriginRegistered, Object: "web", ObjectKind: "container", Desired: Desired{State: RunRunning, Policy: PolicyReport}}
		}, func(o *Observed) { *o = Observed{Phase: "degraded", Reason: "health check failing"} },
			[]want{{"health", ActInvestigate, RiskMedium, PermitReport, false}}},
		{"container running though stopped is desired", func(t *Target) {
			*t = Target{Name: "web", Origin: OriginRegistered, Object: "web", ObjectKind: "container", Desired: Desired{State: RunStopped, Policy: PolicyReport}}
		}, func(o *Observed) { *o = Observed{Phase: "running"} },
			[]want{{"state", ActStop, RiskMedium, PermitReport, false}}},
		{"container gone", func(t *Target) {
			*t = Target{Name: "web", Origin: OriginRegistered, Object: "web", ObjectKind: "container", Desired: Desired{State: RunRunning, Policy: PolicyReport}}
		}, func(o *Observed) { *o = Observed{Phase: "absent"} },
			[]want{{"container", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"engine unreachable", func(t *Target) {
			*t = Target{Name: "web", Origin: OriginRegistered, Object: "web", ObjectKind: "container", Desired: Desired{State: RunRunning, Policy: PolicyReport}}
		}, func(o *Observed) {
			*o = Observed{Phase: "unknown", Reason: "docker engine: no socket at /var/run/docker.sock"}
		},
			[]want{{"container", ActInvestigate, RiskMedium, PermitReport, false}}},
		{"workload scaled outside airctl", func(t *Target) {
			*t = Target{Name: "web", Origin: OriginAdopted, Object: "default/deployment/web", ObjectKind: "workload", Identity: "u1", Replicas: 2, Desired: Desired{State: RunRunning, Policy: PolicyApply}}
		}, func(o *Observed) { *o = Observed{Phase: "running", Replicas: 5} },
			[]want{{"replicas", ActInvestigate, RiskMedium, PermitReport, false}}},
		{"workload scaled to zero: an admin may start it", func(t *Target) {
			*t = Target{Name: "web", Origin: OriginAdopted, Object: "default/deployment/web", ObjectKind: "workload", Identity: "u1", Replicas: 2, Desired: Desired{State: RunRunning, Policy: PolicyApply}}
		}, func(o *Observed) { *o = Observed{Phase: "stopped", Reason: "scaled to zero"} },
			[]want{{"state", ActStart, RiskLow, PermitApply, false}}},
		{"workload created anew", func(t *Target) {
			*t = Target{Name: "web", Origin: OriginAdopted, Object: "default/deployment/web", ObjectKind: "workload", Identity: "u1", Replicas: 2, Desired: Desired{State: RunRunning, Policy: PolicyApply}}
		}, func(o *Observed) { *o = Observed{Phase: "absent", Replaced: "u2"} },
			[]want{{"workload.id", ActInvestigate, RiskHigh, PermitReport, false}}},
		{"container starting is no drift yet", func(t *Target) {
			*t = Target{Name: "web", Origin: OriginRegistered, Object: "web", ObjectKind: "container", Desired: Desired{State: RunRunning, Policy: PolicyReport}}
		}, func(o *Observed) { *o = Observed{Phase: "starting"} }, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tg, ob := target(), observed()
			if c.t != nil {
				c.t(&tg)
			}
			if c.o != nil {
				c.o(&ob)
			}
			got := Diff(tg, ob)
			if len(got) != len(c.want) {
				t.Fatalf("got %d items, want %d: %s", len(got), len(c.want), Summary(got))
			}
			for i, w := range c.want {
				g := got[i]
				if g.Field != w.field || g.Action != w.action || g.Risk != w.risk || g.Permit != w.permit || (g.Blocked != "") != w.blocked {
					t.Errorf("item %d: got %+v, want %+v", i, g, w)
				}
				if g.Expected == "" || g.Actual == "" {
					t.Errorf("item %d lacks expected/actual: %+v", i, g)
				}
			}
		})
	}
}

func TestFingerprint(t *testing.T) {
	tg, ob := target(), observed()
	base := Fingerprint(tg, ob)
	ob2 := observed()
	ob2.MainPID, ob2.Process.PID, ob2.Listeners[8080][0].PID = 1, 2, 3
	if Fingerprint(tg, ob2) != base {
		t.Error("fingerprint depends on volatile pids")
	}
	for name, mut := range map[string]func(*Target, *Observed){
		"active state": func(_ *Target, o *Observed) { o.ActiveState = "inactive" },
		"file state":   func(_ *Target, o *Observed) { o.UnitFileState = "disabled" },
		"process uid":  func(_ *Target, o *Observed) { o.Process.UID = 0 },
		"port owner":   func(_ *Target, o *Observed) { o.Listeners[8080][0].Unit = "x.service" },
		"revision":     func(t *Target, _ *Observed) { t.Revision++ },
		"policy":       func(t *Target, _ *Observed) { t.Desired.Policy = PolicyApply },
	} {
		tg, ob := target(), observed()
		mut(&tg, &ob)
		if Fingerprint(tg, ob) == base {
			t.Errorf("fingerprint ignores %s", name)
		}
	}
}

func TestExecutableAndSummary(t *testing.T) {
	for a, want := range map[string]bool{ActStart: true, ActStop: true, ActEnable: true, ActDisable: true, ActReinstall: false, ActInvestigate: false} {
		if Executable(a) != want {
			t.Errorf("Executable(%s)", a)
		}
	}
	tg, ob := target(), observed()
	ob.ActiveState = "inactive"
	if s := Summary(Diff(tg, ob)); !strings.Contains(s, "state=inactive/running (want running; start, low risk, report)") {
		t.Errorf("summary %q", s)
	}
}

func TestTargetFrom(t *testing.T) {
	r := Record{Name: "web", Origin: OriginManaged, Installed: true, Revision: 4, InstalledDigest: "d",
		Unit: "web.service", User: "ops", Group: "ops", UID: 7, GID: 8, ExecStart: []string{"/aircreach/services/web/run", "-v"},
		Ports: []int{80}, Object: "c", ObjectKind: "container", Desired: Desired{State: RunRunning, Policy: PolicyAuto}, Plain: true}
	tg := TargetFrom(r)
	if !tg.Rendered || tg.UnitDigest != "d" || tg.ExecStart[0] != "/aircreach/services/web/run" || tg.UID != 7 ||
		tg.Ports[0] != 80 || tg.Object != "c" || !tg.Plain || tg.Unit != "web.service" {
		t.Fatalf("%+v", tg)
	}
	r.Origin, r.Installed = OriginRegistered, false
	if tg := TargetFrom(r); tg.Rendered || tg.ExecStart != nil || tg.UID != 7 || tg.User != "ops" {
		t.Fatalf("registered: %+v", tg)
	}
}

func ptr(b bool) *bool { return &b }
