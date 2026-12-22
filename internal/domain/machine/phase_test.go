package machine

import "testing"

func TestSystemdPhase(t *testing.T) {
	for _, c := range []struct {
		load, loadErr, active string
		want                  Phase
		reason                string
	}{
		{"not-found", "", "inactive", PhaseAbsent, ""},
		{"masked", "", "inactive", PhaseStopped, "err.detail.systemd.masked"},
		{"error", "Unit x.service has a bad unit file setting.", "inactive", PhaseFailed, "err.detail.systemd.load_error"},
		{"bad-setting", "", "inactive", PhaseFailed, "err.detail.systemd.load_failed"},
		{"loaded", "", "active", PhaseRunning, ""},
		{"loaded", "", "reloading", PhaseRunning, ""},
		{"loaded", "", "refreshing", PhaseRunning, ""},
		{"loaded", "", "activating", PhaseStarting, ""},
		{"loaded", "", "deactivating", PhaseStopping, ""},
		{"loaded", "", "inactive", PhaseStopped, ""},
		{"loaded", "", "maintenance", PhaseStopped, ""},
		{"loaded", "", "failed", PhaseFailed, ""},
		{"loaded", "", "odd", PhaseUnknown, "err.detail.systemd.unknown_state"},
	} {
		p, why := SystemdPhase(SystemdState{LoadState: c.load, LoadError: c.loadErr, ActiveState: c.active})
		if p != c.want || why.Key != c.reason {
			t.Errorf("%s/%s: %s %q, want %s %q", c.load, c.active, p, why.Key, c.want, c.reason)
		}
	}
}

func TestPhaseAllows(t *testing.T) {
	all := []Phase{PhaseAbsent, PhaseStopped, PhaseStarting, PhaseRunning, PhaseDegraded, PhasePaused, PhaseStopping, PhaseFailed, PhaseUnknown}
	want := map[string][]Phase{
		"start":   {PhaseStopped, PhaseFailed},
		"stop":    {PhaseStarting, PhaseRunning, PhaseDegraded, PhasePaused},
		"restart": {PhaseRunning, PhaseDegraded, PhaseFailed},
		"reload":  {PhaseRunning},
		"enable":  all,
		"disable": all,
	}
	for a, ok := range want {
		for _, p := range all {
			exp := false
			for _, q := range ok {
				exp = exp || q == p
			}
			if p.Allows(a) != exp {
				t.Errorf("%s in %s: %v", a, p, !exp)
			}
		}
	}
	if PhaseRunning.Allows("scale") {
		t.Error("unknown action allowed")
	}
}

func TestDockerPhase(t *testing.T) {
	for _, c := range []struct {
		in     DockerState
		phase  Phase
		reason string
	}{
		{DockerState{Status: "created"}, PhaseStopped, "err.detail.docker.created"},
		{DockerState{Status: "running"}, PhaseRunning, ""},
		{DockerState{Status: "running", Health: "healthy"}, PhaseRunning, ""},
		{DockerState{Status: "running", Health: "starting"}, PhaseStarting, "err.detail.docker.health_starting"},
		{DockerState{Status: "running", Health: "unhealthy"}, PhaseDegraded, "err.detail.docker.health_failing"},
		{DockerState{Status: "paused"}, PhasePaused, ""},
		{DockerState{Status: "restarting"}, PhaseStarting, "err.detail.docker.restarting"},
		{DockerState{Status: "removing"}, PhaseStopping, "err.detail.docker.removing"},
		{DockerState{Status: "exited"}, PhaseStopped, ""},
		{DockerState{Status: "exited", ExitCode: 137}, PhaseFailed, "err.detail.docker.exited"},
		{DockerState{Status: "dead"}, PhaseFailed, "err.detail.docker.dead"},
		{DockerState{Status: "weird"}, PhaseUnknown, "err.detail.docker.unknown_state"},
	} {
		if p, r := DockerPhase(c.in); p != c.phase || r.Key != c.reason {
			t.Errorf("%+v: %s %q, want %s %q", c.in, p, r.Key, c.phase, c.reason)
		}
	}
}

// A member that finished normally (exit 0) neither degrades its project
// nor keeps it from running; a crashed member does.
func TestComposePhaseFinishedMember(t *testing.T) {
	run, done, crashed := DockerState{Status: "running"}, DockerState{Status: "exited"}, DockerState{Status: "exited", ExitCode: 1}
	for _, c := range []struct {
		ms   []DockerState
		want Phase
	}{
		{[]DockerState{run, done}, PhaseRunning},
		{[]DockerState{run, run, done}, PhaseRunning},
		{[]DockerState{run, crashed}, PhaseDegraded},
		{[]DockerState{done, done}, PhaseStopped},
		{[]DockerState{done, crashed}, PhaseFailed},
		{nil, PhaseAbsent},
	} {
		if got, why := ComposePhase(c.ms); got != c.want {
			t.Errorf("%+v: %s (%s), want %s", c.ms, got, why.Key, c.want)
		}
	}
}
