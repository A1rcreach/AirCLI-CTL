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

// ComposePhase maps a compose project's containers to its phase: every
// one running (none unhealthy or starting) is running; some running and
// others not, or one unhealthy, degraded; one starting while none
// failed, starting; none running: failed when one failed, else stopped.
// A member that exited normally (code 0: an init or migration job that
// finished) does not count while another member is left: it neither
// degrades the project nor keeps it from running.
func ComposePhase(ms []DockerState) (Phase, string) {
	var left []DockerState
	for _, m := range ms {
		if m.Status != "exited" || m.ExitCode != 0 {
			left = append(left, m)
		}
	}
	if len(left) == 0 && len(ms) > 0 {
		return PhaseStopped, ""
	}
	ms = left
	running, starting, degraded := 0, 0, 0
	failed := ""
	for _, m := range ms {
		ph, why := DockerPhase(m)
		switch ph {
		case PhaseRunning:
			running++
		case PhaseStarting:
			starting++
		case PhaseDegraded:
			running++
			degraded++
		case PhaseFailed:
			if failed == "" {
				failed = why
			}
		}
	}
	switch {
	case len(ms) == 0:
		return PhaseAbsent, ""
	case running == len(ms) && degraded == 0:
		return PhaseRunning, ""
	case starting > 0 && failed == "":
		return PhaseStarting, fmt.Sprintf("%d of %d containers starting", starting, len(ms))
	case running > 0:
		return PhaseDegraded, fmt.Sprintf("%d of %d containers running, %d unhealthy", running, len(ms), degraded)
	case failed != "":
		return PhaseFailed, "a container " + failed
	}
	return PhaseStopped, ""
}

// KubeState is what the phase of a workload depends on: what its spec
// asks for (a daemon set's: the nodes it should run on), its ready and
// updated pods, whether its controller has seen its latest spec, and a
// pod in CrashLoopBackOff (its name; "" = none).
type KubeState struct {
	DaemonSet                bool
	Replicas, Ready, Updated int
	Generation, Observed     int64
	CrashLoop                string
}

// KubePhase maps a workload's states to its phase and, where the phase
// alone does not say it, the reason: no replicas is stopped (stopping
// while pods are still ready), a pod in CrashLoopBackOff failed (kubelet's
// reason, the only way a StatefulSet or DaemonSet fails), a spec the
// controller has not seen or no ready pod yet starting, every pod ready
// and updated running, else degraded.
func KubePhase(s KubeState) (Phase, string) {
	switch {
	case s.Replicas == 0 && s.DaemonSet:
		return PhaseStopped, "no node matches the host agent set"
	case s.Replicas == 0 && s.Ready > 0:
		return PhaseStopping, fmt.Sprintf("%d pods still ready", s.Ready)
	case s.Replicas == 0:
		return PhaseStopped, "scaled to zero"
	case s.CrashLoop != "":
		return PhaseFailed, "pod " + s.CrashLoop + " is in CrashLoopBackOff"
	case s.Observed < s.Generation:
		return PhaseStarting, "rollout not yet seen by its controller"
	case s.Ready >= s.Replicas && s.Updated >= s.Replicas:
		return PhaseRunning, ""
	case s.Ready == 0:
		return PhaseStarting, fmt.Sprintf("0/%d pods ready", s.Replicas)
	}
	return PhaseDegraded, fmt.Sprintf("%d/%d pods ready, %d updated", s.Ready, s.Replicas, s.Updated)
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
