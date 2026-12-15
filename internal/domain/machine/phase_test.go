package machine

import "testing"

func TestSystemdPhase(t *testing.T) {
	for _, c := range []struct {
		load, loadErr, active string
		want                  Phase
		reason                string
	}{
		{"not-found", "", "inactive", PhaseAbsent, ""},
		{"masked", "", "inactive", PhaseStopped, "masked"},
		{"error", "Unit x.service has a bad unit file setting.", "inactive", PhaseFailed, "Unit x.service has a bad unit file setting."},
		{"bad-setting", "", "inactive", PhaseFailed, "unit failed to load (bad-setting)"},
		{"loaded", "", "active", PhaseRunning, ""},
		{"loaded", "", "reloading", PhaseRunning, ""},
		{"loaded", "", "refreshing", PhaseRunning, ""},
		{"loaded", "", "activating", PhaseStarting, ""},
		{"loaded", "", "deactivating", PhaseStopping, ""},
		{"loaded", "", "inactive", PhaseStopped, ""},
		{"loaded", "", "maintenance", PhaseStopped, ""},
		{"loaded", "", "failed", PhaseFailed, ""},
		{"loaded", "", "odd", PhaseUnknown, "unknown unit state odd"},
	} {
		p, why := SystemdPhase(SystemdState{LoadState: c.load, LoadError: c.loadErr, ActiveState: c.active})
		if p != c.want || why != c.reason {
			t.Errorf("%s/%s: %s %q, want %s %q", c.load, c.active, p, why, c.want, c.reason)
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
