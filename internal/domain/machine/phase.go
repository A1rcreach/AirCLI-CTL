package machine

import "strconv"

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

func phaseReason(key string, kv ...string) Reason {
	r := Reason{Key: key}
	if len(kv) > 0 {
		r.Args = make(map[string]string, len(kv)/2)
		for i := 0; i+1 < len(kv); i += 2 {
			r.Args[kv[i]] = kv[i+1]
		}
	}
	return r
}

// SystemdState is what the phase of a unit depends on.
type SystemdState struct {
	LoadState, LoadError, ActiveState string
}

// SystemdPhase maps a unit's states to its phase and, where the phase
// alone does not say it, the reason.
func SystemdPhase(s SystemdState) (Phase, Reason) {
	switch s.LoadState {
	case "not-found", "":
		return PhaseAbsent, Reason{}
	case "masked":
		return PhaseStopped, phaseReason("err.detail.systemd.masked")
	case "error", "bad-setting":
		if s.LoadError != "" {
			return PhaseFailed, phaseReason("err.detail.systemd.load_error", "detail", s.LoadError)
		}
		return PhaseFailed, phaseReason("err.detail.systemd.load_failed", "state", s.LoadState)
	}
	switch s.ActiveState {
	case "active", "reloading", "refreshing":
		return PhaseRunning, Reason{}
	case "activating":
		return PhaseStarting, Reason{}
	case "deactivating":
		return PhaseStopping, Reason{}
	case "inactive", "maintenance":
		return PhaseStopped, Reason{}
	case "failed":
		return PhaseFailed, Reason{}
	}
	return PhaseUnknown, phaseReason("err.detail.systemd.unknown_state", "state", s.ActiveState)
}

// DockerState is what the phase of a container depends on.
type DockerState struct {
	Status   string // created|running|paused|restarting|removing|exited|dead
	Health   string // starting|healthy|unhealthy; "" = no health check
	ExitCode int
}

// DockerPhase maps a container's states to its phase and, where the
// phase alone does not say it, the reason.
func DockerPhase(s DockerState) (Phase, Reason) {
	switch s.Status {
	case "created":
		return PhaseStopped, phaseReason("err.detail.docker.created")
	case "running":
		switch s.Health {
		case "starting":
			return PhaseStarting, phaseReason("err.detail.docker.health_starting")
		case "unhealthy":
			return PhaseDegraded, phaseReason("err.detail.docker.health_failing")
		}
		return PhaseRunning, Reason{}
	case "paused":
		return PhasePaused, Reason{}
	case "restarting":
		return PhaseStarting, phaseReason("err.detail.docker.restarting")
	case "removing":
		return PhaseStopping, phaseReason("err.detail.docker.removing")
	case "exited":
		if s.ExitCode != 0 {
			return PhaseFailed, phaseReason("err.detail.docker.exited", "code", strconv.Itoa(s.ExitCode))
		}
		return PhaseStopped, Reason{}
	case "dead":
		return PhaseFailed, phaseReason("err.detail.docker.dead")
	}
	return PhaseUnknown, phaseReason("err.detail.docker.unknown_state", "state", s.Status)
}

// ComposePhase maps a compose project's containers to its phase: every
// one running (none unhealthy or starting) is running; some running and
// others not, or one unhealthy, degraded; one starting while none
// failed, starting; none running: failed when one failed, else stopped.
// A member that exited normally (code 0: an init or migration job that
// finished) does not count while another member is left: it neither
// degrades the project nor keeps it from running.
func ComposePhase(ms []DockerState) (Phase, Reason) {
	var left []DockerState
	for _, m := range ms {
		if m.Status != "exited" || m.ExitCode != 0 {
			left = append(left, m)
		}
	}
	if len(left) == 0 && len(ms) > 0 {
		return PhaseStopped, Reason{}
	}
	ms = left
	running, starting, degraded := 0, 0, 0
	failed := Reason{}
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
			if failed.Key == "" {
				failed = why
			}
		}
	}
	switch {
	case len(ms) == 0:
		return PhaseAbsent, Reason{}
	case running == len(ms) && degraded == 0:
		return PhaseRunning, Reason{}
	case starting > 0 && failed.Key == "":
		return PhaseStarting, phaseReason("err.detail.docker.compose_starting", "starting", strconv.Itoa(starting), "total", strconv.Itoa(len(ms)))
	case running > 0:
		return PhaseDegraded, phaseReason("err.detail.docker.compose_degraded", "running", strconv.Itoa(running), "total", strconv.Itoa(len(ms)), "unhealthy", strconv.Itoa(degraded))
	case failed.Key != "":
		return PhaseFailed, failed
	}
	return PhaseStopped, Reason{}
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
func KubePhase(s KubeState) (Phase, Reason) {
	switch {
	case s.Replicas == 0 && s.DaemonSet:
		return PhaseStopped, phaseReason("err.detail.kube.no_matching_node")
	case s.Replicas == 0 && s.Ready > 0:
		return PhaseStopping, phaseReason("err.detail.kube.pods_still_ready", "ready", strconv.Itoa(s.Ready))
	case s.Replicas == 0:
		return PhaseStopped, phaseReason("err.detail.kube.scaled_to_zero")
	case s.CrashLoop != "":
		return PhaseFailed, phaseReason("err.detail.kube.crash_loop", "pod", s.CrashLoop)
	case s.Observed < s.Generation:
		return PhaseStarting, phaseReason("err.detail.kube.rollout_unseen")
	case s.Ready >= s.Replicas && s.Updated >= s.Replicas:
		return PhaseRunning, Reason{}
	case s.Ready == 0:
		return PhaseStarting, phaseReason("err.detail.kube.pods_ready_none", "replicas", strconv.Itoa(s.Replicas))
	}
	return PhaseDegraded, phaseReason("err.detail.kube.pods_ready", "ready", strconv.Itoa(s.Ready), "replicas", strconv.Itoa(s.Replicas), "updated", strconv.Itoa(s.Updated))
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
