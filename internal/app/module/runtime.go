package module

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// BackendRef is a registration's runtime reference as its backend takes
// it.
func BackendRef(r machine.Ref) spi.Ref {
	out := spi.Ref{Kind: spi.RuntimeKind(r.Kind)}
	if r.Systemd != nil {
		out.Systemd = &spi.SystemdRef{Unit: r.Systemd.Unit}
	}
	if r.Docker != nil {
		out.Docker = &spi.DockerRef{Name: r.Docker.Name, ID: r.Docker.ID, Project: r.Docker.Project}
	}
	if k := r.Kube; k != nil {
		out.Kube = &spi.KubeRef{Namespace: k.Namespace, Kind: k.Kind, Name: k.Name, UID: k.UID, Replicas: k.Replicas}
	}
	return out
}

// WireRef is a registration's runtime reference on the wire.
func WireRef(r machine.Ref) api.RuntimeRef {
	return SPIWireRef(BackendRef(r))
}

// SPIWireRef is a backend's reference on the wire.
func SPIWireRef(r spi.Ref) api.RuntimeRef {
	out := api.RuntimeRef{Kind: string(r.Kind)}
	if r.Systemd != nil {
		out.Systemd = &api.SystemdRef{Unit: r.Systemd.Unit}
	}
	if r.Docker != nil {
		out.Docker = &api.DockerRef{Name: r.Docker.Name, ID: r.Docker.ID, Project: r.Docker.Project}
	}
	if k := r.Kube; k != nil {
		out.Kube = &api.KubeRef{Namespace: k.Namespace, Kind: k.Kind, Name: k.Name, UID: k.UID, Replicas: k.Replicas}
	}
	return out
}

// DomainRef is a wire runtime reference as a registration keeps it.
func DomainRef(r api.RuntimeRef) machine.Ref {
	out := machine.Ref{Kind: r.Kind}
	if r.Systemd != nil {
		out.Systemd = &machine.SystemdRef{Unit: r.Systemd.Unit}
	}
	if r.Docker != nil {
		out.Docker = &machine.DockerRef{Name: r.Docker.Name, ID: r.Docker.ID, Project: r.Docker.Project}
	}
	if k := r.Kube; k != nil {
		out.Kube = &machine.KubeRef{Namespace: k.Namespace, Kind: k.Kind, Name: k.Name, UID: k.UID, Replicas: k.Replicas}
	}
	return out
}

// short is an identity's first 12 characters (a container ID's short
// form).
func short(id string) string { return id[:min(12, len(id))] }

// MachineProcs are processes as the adoption rules see them.
func MachineProcs(ps []spi.ProcessInfo) []machine.Proc {
	out := make([]machine.Proc, len(ps))
	for i, p := range ps {
		out[i] = machine.Proc{PID: p.PID, PPID: p.PPID, Comm: p.Comm, Exe: p.Exe, Unit: p.Unit, Cgroup: p.Cgroup, Age: p.Age}
	}
	return out
}

// Phase is the phase of an observed object and, where the phase alone
// does not say it, the reason.
func Phase(o spi.Observation) (machine.Phase, machine.Reason) {
	switch {
	case !o.Present && o.Replaced != "":
		return machine.PhaseAbsent, machine.Reason{Key: "err.detail.service.replaced", Args: map[string]string{"id": short(o.Replaced)}}
	case !o.Present:
		return machine.PhaseAbsent, machine.Reason{}
	case o.Native.Systemd != nil:
		n := o.Native.Systemd
		return machine.SystemdPhase(machine.SystemdState{LoadState: n.LoadState, LoadError: n.LoadError, ActiveState: n.ActiveState})
	case o.Native.Docker != nil:
		n := o.Native.Docker
		return machine.DockerPhase(machine.DockerState{Status: n.Status, Health: n.Health, ExitCode: n.ExitCode})
	case o.Native.Compose != nil:
		var ms []machine.DockerState
		for _, m := range o.Native.Compose.Members {
			ms = append(ms, machine.DockerState{Status: m.Status, Health: m.Health, ExitCode: m.ExitCode})
		}
		return machine.ComposePhase(ms)
	case o.Native.Kube != nil:
		n := o.Native.Kube
		s := machine.KubeState{DaemonSet: n.Kind == spi.KubeDaemonSet, Replicas: n.Replicas, Ready: n.Ready, Updated: n.Updated,
			Generation: n.Generation, Observed: n.ObservedGeneration}
		for _, p := range n.Pods {
			if p.Waiting == "CrashLoopBackOff" && s.CrashLoop == "" {
				s.CrashLoop = p.Name
			}
		}
		return machine.KubePhase(s)
	}
	return machine.PhaseUnknown, machine.Reason{Key: "err.detail.service.runtime_silent"}
}
