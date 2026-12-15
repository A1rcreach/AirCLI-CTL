package machine

import "fmt"

// Phase is the runtime-independent phase of a service object.
type Phase string

// Phases.
const (
	PhaseAbsent   Phase = "absent"   // the runtime has no such object
	PhaseStopped  Phase = "stopped"  // it exists and does not run
	PhaseStarting Phase = "starting" // it is starting, not ready yet
	PhaseRunning  Phase = "running"  // it runs and is ready
	PhaseDegraded Phase = "degraded" // it runs, not fully healthy
	PhasePaused   Phase = "paused"   // it is frozen
	PhaseStopping Phase = "stopping" // it is stopping
	PhaseFailed   Phase = "failed"   // it exited abnormally or failed to start
	PhaseUnknown  Phase = "unknown"  // the runtime is unreachable or the observation failed
)

// SystemdState is what the phase of a unit depends on.
type SystemdState struct {
	LoadState, LoadError, ActiveState string
}

// SystemdPhase maps a unit's states to its phase and, where the phase
// alone does not say it, the reason.
func SystemdPhase(s SystemdState) (Phase, string) {
	switch s.LoadState {
	case "not-found", "":
		return PhaseAbsent, ""
	case "masked":
		return PhaseStopped, "masked"
	case "error", "bad-setting":
		if s.LoadError != "" {
			return PhaseFailed, s.LoadError
		}
		return PhaseFailed, "unit failed to load (" + s.LoadState + ")"
	}
	switch s.ActiveState {
	case "active", "reloading", "refreshing":
		return PhaseRunning, ""
	case "activating":
		return PhaseStarting, ""
	case "deactivating":
		return PhaseStopping, ""
	case "inactive", "maintenance":
		return PhaseStopped, ""
	case "failed":
		return PhaseFailed, ""
	}
	return PhaseUnknown, "unknown unit state " + s.ActiveState
}

// DockerState is what the phase of a container depends on.
type DockerState struct {
	Status   string // created|running|paused|restarting|removing|exited|dead
	Health   string // starting|healthy|unhealthy; "" = no health check
	ExitCode int
}

// DockerPhase maps a container's states to its phase and, where the
// phase alone does not say it, the reason.
func DockerPhase(s DockerState) (Phase, string) {
	switch s.Status {
	case "created":
		return PhaseStopped, "created, never started"
	case "running":
		switch s.Health {
		case "starting":
			return PhaseStarting, "health check starting"
		case "unhealthy":
			return PhaseDegraded, "health check failing"
		}
		return PhaseRunning, ""
	case "paused":
		return PhasePaused, ""
	case "restarting":
		return PhaseStarting, "restarting (restart policy)"
	case "removing":
		return PhaseStopping, "being removed"
	case "exited":
		if s.ExitCode != 0 {
			return PhaseFailed, fmt.Sprintf("exited with code %d", s.ExitCode)
		}
		return PhaseStopped, ""
	case "dead":
		return PhaseFailed, "dead (the engine could not remove or stop it)"
	}
	return PhaseUnknown, "unknown container state " + s.Status
}

// Allows reports whether action may run in phase p: start from stopped
// or failed, stop from running, starting, degraded or paused, restart
// from running, degraded or failed, reload from running; enable and
// disable in any phase.
func (p Phase) Allows(action string) bool {
	in := func(ps ...Phase) bool {
		for _, x := range ps {
			if x == p {
				return true
			}
		}
		return false
	}
	switch action {
	case "start":
		return in(PhaseStopped, PhaseFailed)
	case "stop":
		return in(PhaseRunning, PhaseStarting, PhaseDegraded, PhasePaused)
	case "restart":
		return in(PhaseRunning, PhaseDegraded, PhaseFailed)
	case "reload":
		return p == PhaseRunning
	case "enable", "disable":
		return true
	}
	return false
}
