// Package service is the service contract: who a service is, as whom and
// how it runs, what airctl watches about it and which state it should be
// in. It validates and classifies; it is pure (no I/O).
package service

import (
	"encoding/json"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Origin says how a service came under airctl.
type Origin string

// Origins.
const (
	OriginManaged    Origin = "managed"    // airctl renders and owns the artifact (unit)
	OriginAdopted    Origin = "adopted"    // external unit taken over by airctl's drop-in; then like managed
	OriginRegistered Origin = "registered" // only recorded and supervised; AirCreach never changes it
)

// RuntimeKind names the runtime a service lives in.
type RuntimeKind string

// Runtimes.
const (
	RuntimeSystemd RuntimeKind = "systemd"
	RuntimeDocker  RuntimeKind = "docker"
	RuntimeKube    RuntimeKind = "kube"
)

// Restart policies.
var Restarts = map[string]bool{"on-failure": true, "always": true, "no": true}

// Hardening levels.
const (
	HardeningStrict  = "strict"
	HardeningRelaxed = "relaxed" // needs a sandbox grant; only NoNewPrivileges is relaxed
)

// EnvPathKeys may point at directories inside the service directory.
var EnvPathKeys = map[string]bool{
	"HOME": true, "TMPDIR": true, "XDG_CONFIG_HOME": true, "XDG_CACHE_HOME": true,
	"XDG_DATA_HOME": true, "XDG_STATE_HOME": true,
}

// Identity is a run identity (the ops identity plain services run as).
type Identity struct {
	User  string
	Group string
}

// Spec is the declared contract of one service: the runtime-independent
// part and the branch of its runtime. Which groups are required depends
// on the origin (see Validate).
type Spec struct {
	Name string `json:"name"`
	// Home and Group place the service directory in a managed service
	// root (<root>/<home>/[<group>/]<name>); only a service with a
	// directory has them (NeedsHome). A container or workload is told
	// apart by its runtime, not by where it lives.
	Home        string      `json:"home,omitempty"`
	Group       string      `json:"group,omitempty"`
	Description string      `json:"description"`
	Runtime     RuntimeSpec `json:"runtime"`
	// ListenPorts are TCP ports the service must listen on (runtime contract).
	// Reconcile and Monitor read them independently; conflict protection
	// cannot be disabled by turning monitoring off.
	ListenPorts []int   `json:"listen_ports"`
	Desired     Desired `json:"desired"`
	// DependsOn is a note: stored, format-checked and shown; never
	// enforced, ordered or compared.
	DependsOn []string `json:"depends_on"`
}

// RuntimeSpec is the runtime part of a spec: exactly the branch of Kind
// is set (Validate).
type RuntimeSpec struct {
	Kind    RuntimeKind  `json:"kind"`
	Systemd *SystemdSpec `json:"systemd,omitempty"`
	Docker  *DockerSpec  `json:"docker,omitempty"`
	Kube    *KubeSpec    `json:"kube,omitempty"`
}

// DockerSpec is the container a service is: its name, its ID (the
// container's identity; "" while there is none) and its restart policy
// (no|always|unless-stopped|on-failure[:N]; reconcile reports a
// different one as drift). A managed service's container is created by
// airctl from the rest (docker.go): the image, command, plain
// environment, user, published ports and mounts.
type DockerSpec struct {
	Container string `json:"container"`
	ID        string `json:"id"`
	// Project, set alone, makes the service a compose project (its
	// containers carry the project's label; registered or adopted only).
	Project string            `json:"project,omitempty"`
	Restart string            `json:"restart"`
	Image   string            `json:"image,omitempty"`
	Command []string          `json:"command,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	User    string            `json:"user,omitempty"`
	Ports   []DockerPort      `json:"ports,omitempty"`
	Mounts  []DockerMount     `json:"mounts,omitempty"`
}

// SystemdSpec is how a systemd service runs.
type SystemdSpec struct {
	Run         RunIdentity  `json:"run"`
	Exec        Exec         `json:"exec"`
	Unit        UnitConfig   `json:"unit"`
	Credentials []Credential `json:"credentials"`
}

// RunIdentity is who the service runs as. There are no supplementary
// groups: units always carry an empty SupplementaryGroups=.
type RunIdentity struct {
	User  string `json:"user"`
	Group string `json:"group"`
}

// Exec is how the process starts.
type Exec struct {
	Argv       []string          `json:"argv"`        // argv[0] absolute or relative to the service directory
	WorkingDir string            `json:"working_dir"` // relative to the service directory
	Env        map[string]string `json:"env"`         // plain variables; secret-looking keys are refused
	EnvPaths   map[string]string `json:"env_paths"`   // HOME/TMPDIR/XDG_*, relative to the service directory
}

// UnitConfig is the backend-neutral unit configuration.
type UnitConfig struct {
	Name           string   `json:"name"` // managed: <name>.service; adopted/registered: the external unit
	Restart        string   `json:"restart"`
	RestartSec     int      `json:"restart_sec"`
	Hardening      string   `json:"hardening"`
	ReadWritePaths []string `json:"read_write_paths"` // relative; created at create; the service directory is always writable
}

// Credential delivers one secret to the service by reference.
type Credential struct {
	Name    string `json:"name"`
	Ref     string `json:"ref"`     // secret://<name>
	Deliver string `json:"deliver"` // file (default) | env:<KEY> | arg:<index>
}

// MonitorConfig is behavior-monitor settings for one service. It is not
// part of the runtime contract (listen ports are on Spec); service edit
// does not overwrite it unless an explicit monitor write is used.
type MonitorConfig struct {
	Enabled bool
	Paths   []string
	// Anchors are derived from the runtime object (a compose project's
	// working directory, a container's bind sources) and refreshed by
	// discovery; they cover directories like Paths but are never declared.
	Anchors      []string
	ExternalDeps []string
	History      History
}

// History is optional background resource sampling (no instance CRUD).
type History struct {
	Enabled      bool
	Interval     string // e.g. 30s
	RawRetention string // e.g. 7d
	Aggregate    string // e.g. 1h; empty = no aggregate
	AggRetention string
}

// Record is a stored service.
type Record struct {
	// ID is the stable service identity (UUID). Name is the current handle;
	// history and findings key by ID for multi-node readiness.
	ID      string
	Spec    Spec
	Monitor MonitorConfig
	Origin  Origin
	// Auto marks a registration discovery made: discovery refreshes it
	// and removes it once its object is gone past the grace. Pinned marks
	// a service an admin took over (adopted, or a registration kept):
	// discovery never removes it. Both are orthogonal to the origin.
	Auto           bool
	Pinned         bool
	Revision       int64 // compare-and-swap counter
	Installed      bool
	ArtifactDigest string // sha256 of the installed artifact (unit text)
	// Delivered is, per credential, the version of its secret the
	// installed artifact delivers (none when not installed); it is what a
	// prune holds on to (secret_bindings.delivered).
	Delivered map[string]int
	Note      string
	CreatedAt int64
	UpdatedAt int64
}

// Name and UnitName are shorthands for the spec's.
func (r Record) Name() string     { return r.Spec.Name }
func (r Record) UnitName() string { return r.Spec.UnitName() }

// Collectable reports whether discovery may remove the record once its
// object is gone: an automatic registration nobody pinned.
func (r Record) Collectable() bool { return r.Auto && !r.Pinned && r.Origin == OriginRegistered }

// NeedsHome reports whether a service of origin on runtime has a
// directory in a managed service root: managed services (a container's
// binds are its subdirectories) and adopted systemd units.
// DefaultHome is the home of a service whose contract names none: the
// builtin service root.
const DefaultHome = "services"

func NeedsHome(origin Origin, runtime RuntimeKind) bool {
	return origin == OriginManaged || origin == OriginAdopted && runtime == RuntimeSystemd
}

// Renders reports whether airctl renders an artifact for the service
// and gives it a service directory (a managed or adopted systemd
// service).
func (r Record) Renders() bool { return r.Origin != OriginRegistered && r.Spec.Runtime.Systemd != nil }

// Identity is the identity of the service's runtime object a plan step
// expects: a container's ID, a workload's UID ("" for a systemd unit,
// whose state is not an owned object).
func (s Spec) Identity() string {
	switch {
	case s.Runtime.Docker != nil:
		return s.Runtime.Docker.ID
	case s.Runtime.Kube != nil:
		return s.Runtime.Kube.UID
	}
	return ""
}

// UnitName is the unit of a systemd service ("" for another runtime).
func (s Spec) UnitName() string {
	if s.Runtime.Systemd == nil {
		return ""
	}
	return s.Runtime.Systemd.Unit.Name
}

// RunAs is the identity a systemd service is declared to run as (zero
// for another runtime, or when not declared).
func (s Spec) RunAs() RunIdentity {
	if s.Runtime.Systemd == nil {
		return RunIdentity{}
	}
	return s.Runtime.Systemd.Run
}

// Credentials are the credentials a systemd service receives (none for
// another runtime).
func (s Spec) Credentials() []Credential {
	if s.Runtime.Systemd == nil {
		return nil
	}
	return s.Runtime.Systemd.Credentials
}

// Grant kinds.
const (
	GrantRunAs   = "run_as"
	GrantSandbox = "sandbox"
)

// Grant is an admin decision bound to one spec digest.
type Grant struct {
	Service    string
	Kind       string
	SpecDigest string
	Reason     string
	GrantedBy  string
	CreatedAt  int64
}

// GrantKinds lists every grant kind.
var GrantKinds = []string{GrantRunAs, GrantSandbox}

// Grants are one service's grants by kind.
type Grants map[string]Grant

// Kinds lists the kinds held, sorted.
func (a Grants) Kinds() []string {
	return slices.Sorted(maps.Keys(a))
}

// Bound reports whether an grant of kind exists and whether it is bound
// to s (granted for exactly this contract).
func (a Grants) Bound(kind string, s Spec) (has, valid bool) {
	ap, ok := a[kind]
	return ok, ok && ap.SpecDigest == Digest(s)
}

// UnitName is the unit airctl generates for a managed service.
func UnitName(name string) string { return name + ".service" }

// Normalize fills the defaults of a spec stored with origin; ops is the
// identity a service runs as unless an granted identity is given.
func (s *Spec) Normalize(origin Origin, ops Identity) {
	if s.Home == "" && NeedsHome(origin, s.Runtime.Kind) {
		s.Home = DefaultHome
	}
	if s.DependsOn == nil {
		s.DependsOn = []string{}
	}
	if s.ListenPorts == nil {
		s.ListenPorts = []int{}
	}
	s.Desired.normalize(origin, s.Runtime.Kind)
	if sd := s.Runtime.Systemd; sd != nil {
		sd.normalize(s.Name, origin, ops)
	}
	if d := s.Runtime.Docker; d != nil {
		d.normalize(s.Name, origin)
	}
	if k := s.Runtime.Kube; k != nil {
		k.normalize()
	}
}

func (s *SystemdSpec) normalize(name string, origin Origin, ops Identity) {
	if s.Credentials == nil {
		s.Credentials = []Credential{}
	}
	for i := range s.Credentials {
		if s.Credentials[i].Deliver == "" {
			s.Credentials[i].Deliver = "file"
		}
	}
	if origin == OriginRegistered {
		if s.Exec.Env == nil && s.Exec.EnvPaths == nil && len(s.Exec.Argv) == 0 {
			s.Exec = Exec{}
		}
		if s.Unit.ReadWritePaths == nil {
			s.Unit.ReadWritePaths = []string{}
		}
		return
	}
	if s.Run.User == "" {
		s.Run.User = ops.User
	}
	if s.Run.Group == "" {
		s.Run.Group = ops.Group
	}
	if s.Exec.WorkingDir == "" {
		s.Exec.WorkingDir = "."
	}
	if s.Exec.Env == nil {
		s.Exec.Env = map[string]string{}
	}
	if s.Exec.EnvPaths == nil {
		s.Exec.EnvPaths = map[string]string{}
	}
	if origin == OriginManaged && s.Unit.Name == "" {
		s.Unit.Name = UnitName(name)
	}
	if s.Unit.Restart == "" {
		s.Unit.Restart = "on-failure"
	}
	if s.Unit.RestartSec == 0 {
		s.Unit.RestartSec = 3
	}
	if s.Unit.Hardening == "" {
		s.Unit.Hardening = HardeningStrict
	}
	if s.Unit.ReadWritePaths == nil {
		s.Unit.ReadWritePaths = []string{}
	}
}

// Digest is the sha256 of the canonical JSON of the parts of a spec that
// decide what runs and as whom (the runtime branch plus the identifying
// name and kind). Grants are bound to it; desired state, listen_ports,
// depends_on and description can change without re-grant.
func Digest(s Spec) string {
	s.Description = ""
	s.Desired = Desired{}
	s.DependsOn = nil
	s.ListenPorts = nil
	b, _ := json.Marshal(s)
	return sha256hex.Sum(b)
}

// TargetDir is the service directory: <root>/<kind>/<name>.
func TargetDir(root string, s Spec) string { return path.Join(root, s.Home, s.Group, s.Name) }

// BinaryPath resolves argv[0] against the service directory.
func BinaryPath(root string, s Spec) string {
	bin := s.Runtime.Systemd.Exec.Argv[0]
	if strings.HasPrefix(bin, "/") {
		return bin
	}
	return path.Join(TargetDir(root, s), bin)
}

// LaunchArgv is the command line a rendered service starts with: the
// resolved binary and its arguments, behind the credential launcher
// when a credential is delivered as an environment variable or argument.
func LaunchArgv(root, credExec string, s Spec) []string {
	sd := s.Runtime.Systemd
	argv := append([]string{BinaryPath(root, s)}, sd.Exec.Argv[1:]...)
	var launch []string
	for _, c := range sd.Credentials {
		switch {
		case strings.HasPrefix(c.Deliver, "env:"):
			launch = append(launch, "--env", strings.TrimPrefix(c.Deliver, "env:")+"="+c.Name)
		case strings.HasPrefix(c.Deliver, "arg:"):
			launch = append(launch, "--arg", strings.TrimPrefix(c.Deliver, "arg:")+"="+c.Name)
		}
	}
	if len(launch) == 0 {
		return argv
	}
	return append(append(append([]string{credExec, CredExecCommand}, launch...), "--"), argv...)
}

// CredExecCommand is the hidden airctl subcommand LaunchArgv runs.
const CredExecCommand = "__credexec"
