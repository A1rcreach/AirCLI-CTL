package machine

import (
	"fmt"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Service is the host agent's registration of a service: the machine facts
// the control service sends with every change of the service
// (service.register). It carries no contract; the host agent watches,
// observes, backs up and enforces its floor from these facts only.
type Service struct {
	Name   string
	Kind   string // the directory root/<kind>/<name>
	Origin string // managed|adopted|registered
	Ref    Ref    // the object in its runtime
	// Installed is whether airctl's artifact is on the unit.
	Installed bool
	Revision  int64 // the control service's revision (stored, never interpreted)
	RunUser   string
	RunGroup  string
	Program   string // the absolute program the unit runs ("" if none)
	Monitor   Monitor
	// Dirs are subdirectories of the service directory (relative).
	Dirs      []string
	UpdatedAt int64
}

// Runtimes.
const (
	RuntimeSystemd = "systemd"
	RuntimeDocker  = "docker"
	RuntimeKube    = "kube"
)

// Ref is the object a service is in its runtime: exactly the branch of
// Kind is set.
type Ref struct {
	Kind    string      `json:"kind"`
	Systemd *SystemdRef `json:"systemd,omitempty"`
	Docker  *DockerRef  `json:"docker,omitempty"`
	Kube    *KubeRef    `json:"kube,omitempty"`
}

// KubeRef is a Kubernetes workload: its namespace, kind and name, its UID
// (its identity) and the replicas a start restores.
type KubeRef struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
	Replicas  int    `json:"replicas"`
}

// DockerRef is a container: its name and its full ID (its identity).
//
// A compose project is named by Project alone.
type DockerRef struct {
	Name    string `json:"name"`
	ID      string `json:"id"`
	Project string `json:"project,omitempty"`
}

// SystemdRef is a systemd unit.
type SystemdRef struct {
	Unit string `json:"unit"`
}

// Unit is the unit of a systemd service ("" for another runtime).
func (r Ref) Unit() string {
	if r.Systemd == nil {
		return ""
	}
	return r.Systemd.Unit
}

// Check validates the variant.
func (r Ref) Check() error {
	switch r.Kind {
	case RuntimeSystemd:
		if r.Systemd == nil || r.Docker != nil || r.Kube != nil {
			return fmt.Errorf("a systemd reference names a unit only")
		}
		return validate.UnitName(r.Systemd.Unit)
	case RuntimeDocker:
		if r.Docker == nil || r.Systemd != nil || r.Kube != nil {
			return fmt.Errorf("a docker reference names a container only")
		}
		if p := r.Docker.Project; p != "" {
			if r.Docker.Name != "" || r.Docker.ID != "" {
				return fmt.Errorf("a compose project reference names the project only")
			}
			return validate.ComposeProject(p)
		}
		if err := validate.ContainerName(r.Docker.Name); err != nil {
			return err
		}
		if r.Docker.ID == "" {
			return nil // no container yet (a managed service not installed) or no more (removed)
		}
		return validate.ContainerID(r.Docker.ID)
	case RuntimeKube:
		k := r.Kube
		if k == nil || r.Systemd != nil || r.Docker != nil {
			return fmt.Errorf("a kube reference names a workload only")
		}
		if err := validate.KubeName(k.Namespace, "namespace"); err != nil {
			return err
		}
		if err := validate.KubeName(k.Name, "workload name"); err != nil {
			return err
		}
		if err := validate.KubeKind(k.Kind); err != nil {
			return err
		}
		if k.Replicas < 0 {
			return fmt.Errorf("replicas below zero")
		}
		return validate.UID(k.UID)
	}
	return fmt.Errorf("unknown runtime %q", r.Kind)
}

// Monitor is what the monitor attributes to a service.
type Monitor struct {
	Paths        []string `json:"paths"`
	Ports        []int    `json:"ports"`
	ExternalDeps []string `json:"external_deps"`
}

// Credential is one credential of a service and its secret.
// Service origins.
const (
	OriginManaged    = "managed"
	OriginAdopted    = "adopted"
	OriginRegistered = "registered"
)

// ServiceKinds are the top-level directories a service may live in.
var ServiceKinds = map[string]bool{"server": true, "workspace": true, "agents": true, "container": true, "system": true}

// HasDir reports whether the service has a directory under the root
// (managed and adopted systemd services, and a managed container, whose
// binds are its subdirectories; another container has its own mounts).
func (s Service) HasDir() bool {
	return s.Origin == OriginManaged || s.Origin == OriginAdopted && s.Ref.Kind == RuntimeSystemd
}

// Dir is the service directory.
func (s Service) Dir(root string) string { return path.Join(root, s.Kind, s.Name) }

// Check validates a registration: the structure only; whether the run
// identity may be used is checked against the host by the executor.
func (s Service) Check() error {
	if err := validate.ServiceName(s.Name); err != nil {
		return err
	}
	if !ServiceKinds[s.Kind] {
		return fmt.Errorf("service %s: unknown kind %q", s.Name, s.Kind)
	}
	switch s.Origin {
	case OriginManaged, OriginAdopted, OriginRegistered:
	default:
		return fmt.Errorf("service %s: unknown origin %q", s.Name, s.Origin)
	}
	if err := s.Ref.Check(); err != nil {
		return fmt.Errorf("service %s: %w", s.Name, err)
	}
	if s.Program != "" && (!path.IsAbs(s.Program) || path.Clean(s.Program) != s.Program) {
		return fmt.Errorf("service %s: program %q is not a clean absolute path", s.Name, s.Program)
	}
	for _, d := range s.Dirs {
		if d == "" || path.IsAbs(d) || path.Clean(d) != d || d == ".." || strings.HasPrefix(d, "../") {
			return fmt.Errorf("service %s: directory %q is not a clean relative path inside the service directory", s.Name, d)
		}
	}
	for _, p := range s.Monitor.Paths {
		if !path.IsAbs(p) {
			return fmt.Errorf("service %s: monitored path %q is not absolute", s.Name, p)
		}
	}
	return nil
}
