package machine

import (
	"fmt"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Service is the daemon's registration of a service: the machine facts
// the CTL service sends with every change of the service
// (service.register). It carries no contract; the daemon watches,
// observes, backs up and enforces its floor from these facts only.
type Service struct {
	Name    string
	Kind    string // the directory root/<kind>/<name>
	Origin  string // managed|adopted|registered
	Backend string // systemd|nohup
	Unit    string // "" for a registration without a unit
	// Installed is whether airctl's artifact is on the unit.
	Installed bool
	Revision  int64 // the CTL service's revision (stored, never interpreted)
	RunUser   string
	RunGroup  string
	Program   string // the absolute program the unit runs ("" if none)
	Monitor   Monitor
	// Credentials name the secret each credential references.
	Credentials []Credential
	// Dirs are subdirectories of the service directory (relative).
	Dirs      []string
	UpdatedAt int64
}

// Monitor is what the monitor attributes to a service.
type Monitor struct {
	Paths        []string `json:"paths"`
	Ports        []int    `json:"ports"`
	Containers   []string `json:"containers"`
	ExternalDeps []string `json:"external_deps"`
}

// Credential is one credential of a service and its secret.
type Credential struct {
	Name   string `json:"name"`
	Secret string `json:"secret"`
}

// Service origins.
const (
	OriginManaged    = "managed"
	OriginAdopted    = "adopted"
	OriginRegistered = "registered"
)

// ServiceKinds are the top-level directories a service may live in.
var ServiceKinds = map[string]bool{"server": true, "workspace": true, "agents": true, "container": true, "system": true}

// HasDir reports whether the service has a directory under the root
// (managed and adopted services).
func (s Service) HasDir() bool { return s.Origin != OriginRegistered }

// Dir is the service directory.
func (s Service) Dir(root string) string { return path.Join(root, s.Kind, s.Name) }

// OnMachine reports whether the service has a unit the daemon watches.
func (s Service) OnMachine() bool { return s.Unit != "" && s.Backend == "systemd" }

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
	if s.Backend != "systemd" && s.Backend != "nohup" {
		return fmt.Errorf("service %s: unknown backend %q", s.Name, s.Backend)
	}
	if s.Unit != "" {
		if err := validate.UnitName(s.Unit); err != nil {
			return err
		}
	}
	if s.Origin != OriginRegistered && s.Unit == "" {
		return fmt.Errorf("service %s: a %s service needs a unit", s.Name, s.Origin)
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
	for _, c := range s.Credentials {
		if c.Name == "" || c.Secret == "" {
			return fmt.Errorf("service %s: a credential needs a name and a secret", s.Name)
		}
	}
	return nil
}
