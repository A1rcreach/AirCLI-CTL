// Package service models airctl services and renders their systemd units.
// It is pure: no I/O, no configuration reads.
package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
)

// Kinds are the top-level directories a service may live in.
var Kinds = map[string]bool{"server": true, "workspace": true, "agents": true, "container": true, "system": true}

// Origins.
const (
	OriginManaged    = "managed"    // unit rendered and owned by airctl
	OriginAdopted    = "adopted"    // external unit taken over; original backed up
	OriginRegistered = "registered" // only recorded (manual / compose / external unit)
)

// States.
const (
	StatePrepared  = "prepared"
	StateInstalled = "installed"
)

// Restart policies.
var Restarts = map[string]bool{"on-failure": true, "always": true, "no": true}

// EnvPathKeys may point at directories inside the service target.
var EnvPathKeys = map[string]bool{
	"HOME": true, "TMPDIR": true, "XDG_CONFIG_HOME": true, "XDG_CACHE_HOME": true,
	"XDG_DATA_HOME": true, "XDG_STATE_HOME": true,
}

var envKeyRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

// Spec is the desired state of a managed service.
type Spec struct {
	Name             string            `json:"name"`
	Kind             string            `json:"kind"`
	Description      string            `json:"description"`
	ExecStart        []string          `json:"exec_start"`
	Directories      []string          `json:"directories"`
	WorkingDirectory string            `json:"working_directory"`
	EnvironmentPaths map[string]string `json:"environment_paths"`
	Environment      map[string]string `json:"environment"`
	Restart          string            `json:"restart"`
	User             string            `json:"user"`
	Group            string            `json:"group"`
	// Desired is the runtime state reconcile converges to (desired.go).
	Desired Desired `json:"desired"`
	// Registration-only fields (origin=registered).
	Target     string   `json:"target,omitempty"`
	Paths      []string `json:"paths,omitempty"`
	Containers []string `json:"containers,omitempty"`
}

// Record is a service row as stored.
type Record struct {
	Name       string
	Kind       string
	Origin     string
	Unit       string
	Spec       Spec
	Revision   int64
	State      string
	UnitDigest string
	Note       string
	CreatedAt  int64
	UpdatedAt  int64
}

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
	User          string
	Group         string
	Reason        string
	ApprovedByUID uint32
	ApprovedBy    string
	CreatedAt     int64
}

// UnitBackup records the original text of an adopted unit.
type UnitBackup struct {
	Service   string
	Unit      string
	SHA256    string
	Path      string
	CreatedAt int64
}

// Normalize fills defaults.
func (s *Spec) Normalize(opsUser, opsGroup string) {
	if s.WorkingDirectory == "" {
		s.WorkingDirectory = "."
	}
	if s.Restart == "" {
		s.Restart = "on-failure"
	}
	if s.User == "" {
		s.User = opsUser
	}
	if s.Group == "" {
		s.Group = opsGroup
	}
	if s.EnvironmentPaths == nil {
		s.EnvironmentPaths = map[string]string{}
	}
	if s.Environment == nil {
		s.Environment = map[string]string{}
	}
	if s.Directories == nil {
		s.Directories = []string{}
	}
	s.Desired.Normalize()
}

// Validate checks a managed spec.
func (s *Spec) Validate() error {
	if err := validate.ServiceName(s.Name); err != nil {
		return err
	}
	if !Kinds[s.Kind] {
		return &validate.Error{Msg: fmt.Sprintf("invalid kind %q", s.Kind)}
	}
	if s.Description != "" {
		if err := validate.Text(s.Description, "description", 200); err != nil {
			return err
		}
	}
	if len(s.ExecStart) == 0 || len(s.ExecStart) > 64 {
		return &validate.Error{Msg: "exec_start must have 1..64 arguments"}
	}
	for i, a := range s.ExecStart {
		if err := validate.NoControl(a, "exec_start"); err != nil {
			return err
		}
		if len(a) > 4096 || (i == 0 && a == "") {
			return &validate.Error{Msg: "invalid exec_start argument"}
		}
	}
	bin := s.ExecStart[0]
	if !strings.HasPrefix(bin, "/") {
		if err := validate.RelPath(bin, false); err != nil {
			return &validate.Error{Msg: "exec_start[0] must be absolute or relative to the service directory"}
		}
	} else if err := validate.AbsPath(bin); err != nil {
		return err
	}
	for _, d := range s.Directories {
		if err := validate.RelPath(d, false); err != nil {
			return err
		}
	}
	if err := validate.RelPath(s.WorkingDirectory, true); err != nil {
		return err
	}
	for k, v := range s.EnvironmentPaths {
		if !EnvPathKeys[k] {
			return &validate.Error{Msg: fmt.Sprintf("unsupported environment path key %q", k)}
		}
		if err := validate.RelPath(v, true); err != nil {
			return err
		}
	}
	for k, v := range s.Environment {
		if !envKeyRe.MatchString(k) || EnvPathKeys[k] {
			return &validate.Error{Msg: fmt.Sprintf("invalid environment key %q", k)}
		}
		if err := validate.NoControl(v, "environment value"); err != nil {
			return err
		}
		if len(v) > 4096 {
			return &validate.Error{Msg: "environment value too long"}
		}
	}
	if !Restarts[s.Restart] {
		return &validate.Error{Msg: fmt.Sprintf("invalid restart %q", s.Restart)}
	}
	if err := validate.UserName(s.User, "user"); err != nil {
		return err
	}
	if err := validate.UserName(s.Group, "group"); err != nil {
		return err
	}
	return s.Desired.Validate(s.Name, OriginManaged)
}

// TargetDir is the service directory under root.
func TargetDir(root string, s Spec) string {
	if s.Target != "" {
		return s.Target
	}
	return path.Join(root, s.Kind, s.Name)
}

// Digest is the sha256 of the canonical spec JSON (map keys sorted by
// encoding/json). Approvals are bound to it. The desired runtime state is
// excluded: it changes neither the code that runs nor its identity, so an
// admin may change it without re-approving an exception.
func Digest(s Spec) string {
	s.Desired = Desired{}
	b, _ := json.Marshal(s)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// BinaryPath resolves exec_start[0] against the target directory.
func BinaryPath(root string, s Spec) string {
	bin := s.ExecStart[0]
	if strings.HasPrefix(bin, "/") {
		return bin
	}
	return path.Join(TargetDir(root, s), bin)
}

// RenderOptions carry approved exceptions into the unit.
type RenderOptions struct {
	AllowNewPrivileges bool
}

var secretRe = regexp.MustCompile(`(?i)(token|secret|passw|apikey|api_key|auth|credential|private)`)

// HasSecret reports whether the unit would carry secret-looking material
// (environment keys or exec arguments), in which case it is written 0600.
func HasSecret(s Spec) bool {
	for k := range s.Environment {
		if secretRe.MatchString(k) {
			return true
		}
	}
	for _, a := range s.ExecStart[1:] {
		if secretRe.MatchString(a) {
			return true
		}
	}
	return false
}

// RenderUnit renders the hardened unit text for a managed spec.
func RenderUnit(root string, s Spec, o RenderOptions) string {
	target := TargetDir(root, s)
	work := target
	if s.WorkingDirectory != "." {
		work = path.Join(target, s.WorkingDirectory)
	}
	env := map[string]string{"HOME": target, "TMPDIR": target}
	for k, v := range s.EnvironmentPaths {
		if v == "." {
			env[k] = target
		} else {
			env[k] = path.Join(target, v)
		}
	}
	for k, v := range s.Environment {
		env[k] = v
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	argv := append([]string{BinaryPath(root, s)}, s.ExecStart[1:]...)
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = Quote(a)
	}
	desc := s.Description
	if desc == "" {
		desc = "airctl managed service " + s.Name
	}
	nnp := "yes"
	if o.AllowNewPrivileges {
		nnp = "no"
	}
	var b strings.Builder
	w := func(l string) { b.WriteString(l); b.WriteByte('\n') }
	w("# Managed by airctl. Do not edit; changes are overwritten.")
	w("[Unit]")
	w("Description=" + desc)
	w("After=network.target")
	w("")
	w("[Service]")
	w("Type=simple")
	w("User=" + s.User)
	w("Group=" + s.Group)
	w("SupplementaryGroups=")
	for _, k := range keys {
		w("Environment=" + Quote(k+"="+env[k]))
	}
	w("WorkingDirectory=" + work)
	w("ExecStart=" + strings.Join(quoted, " "))
	w("Restart=" + s.Restart)
	w("RestartSec=3s")
	w("UMask=0007")
	w("NoNewPrivileges=" + nnp)
	w("ProtectSystem=strict")
	w("ProtectHome=yes")
	w("ReadWritePaths=" + target)
	w("PrivateTmp=yes")
	w("PrivateDevices=yes")
	w("ProtectKernelTunables=yes")
	w("ProtectKernelModules=yes")
	w("ProtectControlGroups=yes")
	w("RestrictSUIDSGID=yes")
	w("LockPersonality=yes")
	w("RestrictNamespaces=yes")
	w("CapabilityBoundingSet=")
	w("")
	w("[Install]")
	w("WantedBy=multi-user.target")
	return b.String()
}

// Quote quotes one argument for systemd ExecStart/Environment syntax.
func Quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '%':
			b.WriteString("%%")
		case '$':
			b.WriteString("$$")
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// TextDigest is the sha256 of a unit text.
func TextDigest(text []byte) string {
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:])
}

var redactRe = regexp.MustCompile(`(?i)((?:token|secret|passw(?:or)?d?|apikey|api_key|auth|credential)[A-Za-z_]*["']?\s*[=:]\s*["']?|(?:-{1,2}(?:token|secret|password|key|auth)[= ]))([^\s"',;]+)`)

// SecretValues returns the values of the spec's secret-looking environment
// variables (at least 4 bytes long, so redaction cannot shred normal text).
func SecretValues(s Spec) []string {
	var out []string
	for k, v := range s.Environment {
		if secretRe.MatchString(k) && len(v) >= 4 {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// Redact replaces secret-looking values in a log line with ***, and every
// occurrence of the given known secret values.
func Redact(line string, secrets ...string) string {
	for _, v := range secrets {
		line = strings.ReplaceAll(line, v, "***")
	}
	return redactRe.ReplaceAllString(line, "${1}***")
}
