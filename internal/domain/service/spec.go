// Package service is the service contract: who a service is, as whom and
// how it runs, what airctl watches about it and which state it should be
// in. It validates and classifies; it is pure (no I/O).
package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Origin says how a service came under airctl.
type Origin string

// Origins.
const (
	OriginManaged    Origin = "managed"    // airctl renders and owns the artifact (unit)
	OriginAdopted    Origin = "adopted"    // external unit taken over; original saved; then like managed
	OriginRegistered Origin = "registered" // only recorded and supervised; airctl never changes it
)

// BackendKind names the runtime a service lives in.
type BackendKind string

// Backends.
const (
	BackendSystemd BackendKind = "systemd"
	BackendNohup   BackendKind = "nohup" // observe-only
)

// Kinds are the top-level directories a service may live in.
var Kinds = map[string]bool{"server": true, "workspace": true, "agents": true, "container": true, "system": true}

// Restart policies.
var Restarts = map[string]bool{"on-failure": true, "always": true, "no": true}

// Hardening levels.
const (
	HardeningStrict  = "strict"
	HardeningRelaxed = "relaxed" // needs a sandbox approval; only NoNewPrivileges is relaxed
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

// Spec is the declared contract of one service. Which groups are required
// depends on the origin (see Validate).
type Spec struct {
	Name        string      `json:"name"`
	Kind        string      `json:"kind"`
	Description string      `json:"description"`
	Backend     BackendKind `json:"backend"`

	Run         RunIdentity  `json:"run"`
	Exec        Exec         `json:"exec"`
	Unit        UnitConfig   `json:"unit"`
	Credentials []Credential `json:"credentials"`
	Monitor     MonitorScope `json:"monitor"`
	Desired     Desired      `json:"desired"`
	// DependsOn is reserved: stored, format-checked and shown; never
	// enforced, ordered or compared.
	DependsOn []string `json:"depends_on"`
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
	Name           string   `json:"name"` // managed: <name>.service; adopted/registered: the external unit ("" = none)
	Restart        string   `json:"restart"`
	RestartSec     int      `json:"restart_sec"`
	Hardening      string   `json:"hardening"`
	ReadWritePaths []string `json:"read_write_paths"` // relative; created at create; the service directory is always writable
}

// MonitorScope is what the monitor attributes to the service.
type MonitorScope struct {
	Paths        []string `json:"paths"`
	Ports        []int    `json:"ports"`
	Containers   []string `json:"containers"`
	ExternalDeps []string `json:"external_deps"`
}

// Credential delivers one secret to the service by reference.
type Credential struct {
	Name    string `json:"name"`
	Ref     string `json:"ref"`     // secret://<name>
	Deliver string `json:"deliver"` // file (default) | env:<KEY> | arg:<index>
}

// Record is a stored service.
type Record struct {
	Spec           Spec
	Origin         Origin
	Revision       int64 // compare-and-swap counter
	Installed      bool
	ArtifactDigest string // sha256 of the installed artifact (unit text)
	Note           string
	CreatedAt      int64
	UpdatedAt      int64
}

// Name, Kind and UnitName are shorthands for the spec's.
func (r Record) Name() string     { return r.Spec.Name }
func (r Record) Kind() string     { return r.Spec.Kind }
func (r Record) UnitName() string { return r.Spec.Unit.Name }

// Approval kinds.
const (
	ApprovalRunAs   = "run_as"
	ApprovalSandbox = "sandbox"
)

// Approval is an admin decision bound to one spec digest.
type Approval struct {
	Service       string
	Kind          string
	SpecDigest    string
	Reason        string
	ApprovedByUID uint32
	ApprovedBy    string
	CreatedAt     int64
}

// ApprovalKinds lists every approval kind.
var ApprovalKinds = []string{ApprovalRunAs, ApprovalSandbox}

// Approvals are one service's approvals by kind.
type Approvals map[string]Approval

// Kinds lists the kinds held, sorted.
func (a Approvals) Kinds() []string {
	out := make([]string, 0, len(a))
	for k := range a {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Bound reports whether an approval of kind exists and whether it is bound
// to s (approved for exactly this contract).
func (a Approvals) Bound(kind string, s Spec) (has, valid bool) {
	ap, ok := a[kind]
	return ok, ok && ap.SpecDigest == Digest(s)
}

// ArtifactOriginal is the original text of an adopted unit.
type ArtifactOriginal struct {
	Service   string
	Unit      string
	SHA256    string
	Path      string
	CreatedAt int64
}

// UnitName is the unit airctl generates for a managed service.
func UnitName(name string) string { return name + ".service" }

// Normalize fills the defaults of a spec stored with origin; ops is the
// identity a service runs as unless an approved identity is given.
func (s *Spec) Normalize(origin Origin, ops Identity) {
	if s.Backend == "" {
		s.Backend = BackendSystemd
	}
	if s.Credentials == nil {
		s.Credentials = []Credential{}
	}
	for i := range s.Credentials {
		if s.Credentials[i].Deliver == "" {
			s.Credentials[i].Deliver = "file"
		}
	}
	if s.DependsOn == nil {
		s.DependsOn = []string{}
	}
	s.Monitor.normalize()
	if origin == OriginRegistered {
		if s.Exec.Env == nil && s.Exec.EnvPaths == nil && len(s.Exec.Argv) == 0 {
			s.Exec = Exec{}
		}
		if s.Unit.ReadWritePaths == nil {
			s.Unit.ReadWritePaths = []string{}
		}
		s.Desired.normalize(origin, s.Unit.Name != "")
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
		s.Unit.Name = UnitName(s.Name)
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
	s.Desired.normalize(origin, true)
}

func (m *MonitorScope) normalize() {
	if m.Paths == nil {
		m.Paths = []string{}
	}
	if m.Ports == nil {
		m.Ports = []int{}
	}
	if m.Containers == nil {
		m.Containers = []string{}
	}
	if m.ExternalDeps == nil {
		m.ExternalDeps = []string{}
	}
}

// Digest is the sha256 of the canonical JSON of the parts of a spec that
// decide what runs and as whom (Run, Exec, Unit, Credentials, plus the
// identifying name, kind and backend). Approvals are bound to it; desired
// state, monitor scope, depends_on and description can change without
// re-approval.
func Digest(s Spec) string {
	s.Description = ""
	s.Desired = Desired{}
	s.Monitor = MonitorScope{}
	s.DependsOn = nil
	b, _ := json.Marshal(s)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// TargetDir is the service directory: <root>/<kind>/<name>.
func TargetDir(root string, s Spec) string { return path.Join(root, s.Kind, s.Name) }

// BinaryPath resolves argv[0] against the service directory.
func BinaryPath(root string, s Spec) string {
	bin := s.Exec.Argv[0]
	if strings.HasPrefix(bin, "/") {
		return bin
	}
	return path.Join(TargetDir(root, s), bin)
}

// LaunchArgv is the command line a rendered service starts with: the
// resolved binary and its arguments, behind the credential launcher
// when a credential is delivered as an environment variable or argument.
func LaunchArgv(root, credExec string, s Spec) []string {
	argv := append([]string{BinaryPath(root, s)}, s.Exec.Argv[1:]...)
	var launch []string
	for _, c := range s.Credentials {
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

// TextDigest is the sha256 of an artifact text.
func TextDigest(text []byte) string {
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:])
}

var redactRe = regexp.MustCompile(`(?i)((?:token|secret|passw(?:or)?d?|apikey|api_key|auth|credential)[A-Za-z_]*["']?\s*[=:]\s*["']?|(?:-{1,2}(?:token|secret|password|key|auth)[= ]))([^\s"',;]+)`)

// Redact replaces secret-looking values in a log line with ***.
func Redact(line string) string { return redactRe.ReplaceAllString(line, "${1}***") }

// CarriesSecret reports whether text holds a secret-looking value (the
// same pattern Redact masks).
func CarriesSecret(text string) bool { return redactRe.MatchString(text) }
