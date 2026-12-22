package machine

import (
	"slices"
	"testing"
	"time"
)

func TestProcessCandidates(t *testing.T) {
	old := 2 * MinProcessAge
	ps := []Proc{
		{PID: 1, Comm: "systemd", Exe: "/usr/lib/systemd/systemd", Unit: "init.scope", Age: old},
		{PID: 10, PPID: 1, Comm: "web", Exe: "/usr/bin/web", Unit: "web.service", Cgroup: "/system.slice/web.service", Age: old},
		{PID: 20, PPID: 1, Comm: "bash", Exe: "/bin/bash", Unit: "session-3.scope", Cgroup: "/user.slice/user-1000.slice/session-3.scope", Age: old},
		{PID: 21, PPID: 20, Comm: "app", Exe: "/srv/app", Unit: "session-3.scope", Cgroup: "/user.slice/user-1000.slice/session-3.scope", Age: old},
		{PID: 22, PPID: 21, Comm: "worker", Exe: "/srv/app", Unit: "session-3.scope", Cgroup: "/user.slice/user-1000.slice/session-3.scope", Age: old},
		{PID: 23, PPID: 22, Comm: "helper", Exe: "/srv/helper", Unit: "session-3.scope", Age: old},
		{PID: 30, PPID: 1, Comm: "fresh", Exe: "/srv/fresh", Age: time.Second},
		{PID: 40, PPID: 1, Comm: "supervisord", Exe: "/usr/bin/python3", Age: old},
		{PID: 41, PPID: 40, Comm: "job", Exe: "/srv/job", Age: old},
		{PID: 50, PPID: 1, Comm: "orphan", Exe: "/srv/orphan", Age: old},
		{PID: 60, PPID: 2, Comm: "kworker/0:1", Age: old},
		{PID: 70, PPID: 1, Comm: "nginx", Exe: "/usr/sbin/nginx", Unit: "docker-abc.scope", Cgroup: "/system.slice/docker-abc.scope", Age: old},
	}
	got := map[uint32]ProcessCandidate{}
	for _, c := range ProcessCandidates(ps) {
		got[c.PID] = c
	}
	if len(got) != 3 {
		t.Fatalf("candidates %+v", got)
	}
	if c := got[21]; !slices.Equal(c.Tree, []uint32{22, 23}) || c.Blocked.Key != "" {
		t.Errorf("app: %+v", c)
	}
	if c := got[40]; c.PID != 0 {
		t.Errorf("supervisord itself offered: %+v", c)
	}
	if c, ok := got[41]; !ok || c.Blocked.Key != "result.candidate.blocked.managed" || c.Blocked.Args["manager"] != "supervisord" {
		t.Errorf("job: %+v", c)
	}
	if c, ok := got[50]; !ok || c.Blocked.Key != "" {
		t.Errorf("orphan: %+v", c)
	}
	for pid, want := range map[uint32]string{
		21: "", 22: "result.candidate.blocked.tree", 10: "result.candidate.blocked.unit",
		20: "result.candidate.blocked.interactive", 30: "result.candidate.blocked.young", 60: "result.candidate.blocked.kernel",
		70: "result.candidate.blocked.unit", 99: "result.candidate.blocked.process_missing", 41: "result.candidate.blocked.managed",
	} {
		if got := ProcessBlocked(ps, pid); got.Key != want {
			t.Errorf("%d: %q, want %q", pid, got.Key, want)
		}
	}
}
