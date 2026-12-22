package machine

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"

	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Service is the host agent's registration of a service: the machine facts
// the control service sends with every change of the service
// (service.register). It carries no contract; the host agent watches,
// observes, backs up and enforces its floor from these facts only.
type Service struct {
	Name string
	// Home and Group place the service directory <root>/<home>/[<group>/]<name>
	// in a managed service root (domain/layout); only a service with a
	// directory has them (runtimes.NeedsHome).
	Home  string
	Group string
	// ExpectDir is the directory the control service placed the service
	// in; the roots must place it there (the plan executor checks).
	ExpectDir string
	Origin    string // managed|adopted|registered
	Ref       Ref    // the object in its runtime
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
	case runtimes.Systemd:
		if r.Systemd == nil || r.Docker != nil || r.Kube != nil {
			return fault.User(fault.Invalid, "err.detail.host.ref_systemd_unit_only", nil, "a systemd reference names a unit only")
		}
		return validate.UnitName(r.Systemd.Unit)
	case runtimes.Docker:
		if r.Docker == nil || r.Systemd != nil || r.Kube != nil {
			return fault.User(fault.Invalid, "err.detail.host.ref_docker_container_only", nil, "a docker reference names a container only")
		}
		if p := r.Docker.Project; p != "" {
			if r.Docker.Name != "" || r.Docker.ID != "" {
				return fault.User(fault.Invalid, "err.detail.host.ref_compose_project_only", nil, "a compose project reference names the project only")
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
	case runtimes.Kube:
		k := r.Kube
		if k == nil || r.Systemd != nil || r.Docker != nil {
			return fault.User(fault.Invalid, "err.detail.host.ref_kube_workload_only", nil, "a kube reference names a workload only")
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
			return fault.User(fault.Invalid, "err.detail.host.replicas_below_zero", nil, "replicas below zero")
		}
		return validate.UID(k.UID)
	}
	return fault.User(fault.Invalid, "err.detail.host.unknown_runtime", map[string]string{"runtime": fmt.Sprint(r.Kind)}, "unknown runtime %q", r.Kind)
}

// Monitor is what the monitor attributes to a service: the paths the
// operator declared (Paths) and those AirCreach derived from the runtime
// object (Anchors: a compose project's working directory, a container's
// bind sources; refreshed by discovery), kept apart so a refresh never
// touches a declaration.
type Monitor struct {
	// Enabled is whether the service's behavior is checked (external
	// dependencies, declared paths); its paths and anchors cover
	// directories either way.
	Enabled      bool     `json:"enabled"`
	Paths        []string `json:"paths"`
	Anchors      []string `json:"anchors"`
	Ports        []int    `json:"ports"`
	ExternalDeps []string `json:"external_deps"`
}

// HasDir reports whether the service has a directory in a managed
// service root.
func (s Service) HasDir() bool { return s.Home != "" }

// Dir is the service directory as the roots place it ("" for a service
// without one, or whose root is gone): the catalog's root computes it
// (layout.ServiceRoot.Dir), never the service.
func (s Service) Dir(roots layout.Catalog) string {
	d, err := roots.ServiceDir(s.Home, s.Group, s.Name)
	if err != nil {
		return ""
	}
	return d
}

// Check validates a registration: the structure only; whether the run
// identity may be used is checked against the host by the executor.
func (s Service) Check() error {
	if err := validate.ServiceName(s.Name); err != nil {
		return err
	}
	switch s.Origin {
	case runtimes.OriginManaged, runtimes.OriginAdopted, runtimes.OriginRegistered:
	default:
		return fault.User(fault.Invalid, "err.detail.service.unknown_origin", map[string]string{"name": s.Name, "origin": s.Origin}, "service %s: unknown origin %q", s.Name, s.Origin)
	}
	switch need := runtimes.NeedsHome(s.Origin, s.Ref.Kind); {
	case need && s.Home == "":
		return fault.User(fault.Invalid, "err.detail.service.needs_home", map[string]string{"name": s.Name, "origin": s.Origin, "kind": string(s.Ref.Kind)}, "service %s: a %s %s service lives in a service root (home)", s.Name, s.Origin, s.Ref.Kind)
	case !need && (s.Home != "" || s.Group != "" || s.ExpectDir != ""):
		return fault.User(fault.Invalid, "err.detail.service.no_directory", map[string]string{"name": s.Name, "origin": s.Origin, "kind": string(s.Ref.Kind)}, "service %s: a %s %s service has no service directory (no home, group or dir)", s.Name, s.Origin, s.Ref.Kind)
	case need && (!path.IsAbs(s.ExpectDir) || path.Clean(s.ExpectDir) != s.ExpectDir || path.Base(s.ExpectDir) != s.Name):
		return fault.User(fault.Invalid, "err.detail.service.expect_dir", map[string]string{"name": s.Name, "dir": s.ExpectDir}, "service %s: directory %q is not a clean absolute path ending in the service's name", s.Name, s.ExpectDir)
	case need:
		if err := validate.ServiceHome(s.Home); err != nil {
			return err
		}
		if s.Group != "" {
			if err := validate.ServiceGroup(s.Group); err != nil {
				return err
			}
		}
	}
	if err := s.Ref.Check(); err != nil {
		return err
	}
	if s.Program != "" && (!path.IsAbs(s.Program) || path.Clean(s.Program) != s.Program) {
		return fault.User(fault.Invalid, "err.detail.service.program", map[string]string{"name": s.Name, "program": s.Program}, "service %s: program %q is not a clean absolute path", s.Name, s.Program)
	}
	for _, d := range s.Dirs {
		if d == "" || path.IsAbs(d) || path.Clean(d) != d || d == ".." || strings.HasPrefix(d, "../") {
			return fault.User(fault.Invalid, "err.detail.service.rel_dir", map[string]string{"name": s.Name, "dir": d}, "service %s: directory %q is not a clean relative path inside the service directory", s.Name, d)
		}
	}
	for _, p := range append(slices.Clone(s.Monitor.Paths), s.Monitor.Anchors...) {
		if !path.IsAbs(p) || path.Clean(p) != p {
			return fault.User(fault.Invalid, "err.detail.service.monitor_path", map[string]string{"name": s.Name, "path": p}, "service %s: monitored path %q is not a clean absolute path", s.Name, p)
		}
	}
	return nil
}
