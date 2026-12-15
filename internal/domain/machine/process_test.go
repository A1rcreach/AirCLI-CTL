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
	if c := got[21]; !slices.Equal(c.Tree, []uint32{22, 23}) || c.Blocked != "" {
		t.Errorf("app: %+v", c)
	}
	if c := got[40]; c.PID != 0 {
		t.Errorf("supervisord itself offered: %+v", c)
	}
	if c, ok := got[41]; !ok || c.Blocked != "managed by supervisord" {
		t.Errorf("job: %+v", c)
	}
	if c, ok := got[50]; !ok || c.Blocked != "" {
		t.Errorf("orphan: %+v", c)
	}
	for pid, want := range map[uint32]string{
		21: "", 22: "it is part of process 21's tree; adopt that", 10: "it belongs to web.service; adopt that instead",
		20: "bash is an interactive program", 30: "it has run for less than 1m0s", 60: "a kernel thread",
		70: "it belongs to docker-abc.scope; adopt that instead", 99: "process 99 does not exist", 41: "managed by supervisord",
	} {
		if got := ProcessBlocked(ps, pid); got != want {
			t.Errorf("%d: %q, want %q", pid, got, want)
		}
	}
}
