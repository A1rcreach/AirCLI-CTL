package service

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/secretref"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

var (
	envKeyRe    = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	secretKeyRe = regexp.MustCompile(`(?i)token|secret|passw|apikey|api_key|auth|credential|private`)
	// a flag naming a secret: --token, --api-key=…, -password …
	secretFlagRe = regexp.MustCompile(`(?i)^-{1,2}[a-z0-9_-]*(token|secret|passw|apikey|api[_-]key|auth|credential|private)[a-z0-9_-]*(=|$)`)
	credNameRe   = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	// a container's restart policy as the host agent reports it
	restartPolicyRe = regexp.MustCompile(`^(no|always|unless-stopped|on-failure(:[1-9][0-9]{0,5})?)$`)
)

// Validate checks a normalized spec for origin (the matrix of
// docs/architecture/modules.md §1.3). Secret-looking plain values are
// refused as unsafe without echoing the value.
func (s Spec) Validate(origin Origin) error {
	if err := validate.ServiceName(s.Name); err != nil {
		return err
	}
	if s.Name == "airctl" || strings.HasPrefix(s.Name, "airctl-") {
		return validate.Invalid("service names airctl and airctl-* are reserved")
	}
	if len(s.ListenPorts) > 32 {
		return validate.Invalid("too many listen_ports")
	}
	for _, p := range s.ListenPorts {
		if p < 1 || p > 65535 {
			return validate.Invalid("listen_ports: invalid port %d", p)
		}
	}
	if s.Description != "" {
		if err := validate.Text(s.Description, "description", 200); err != nil {
			return err
		}
	}
	if err := s.Runtime.validate(); err != nil {
		return err
	}
	if !Origins[origin] {
		return validate.Invalid("invalid origin %q", origin)
	}
	if err := s.validateHome(origin); err != nil {
		return err
	}
	switch {
	case s.Runtime.Systemd != nil:
		if err := s.Runtime.Systemd.validate(s.Name, origin); err != nil {
			return err
		}
	case s.Runtime.Docker != nil:
		if err := s.Runtime.Docker.validate(s.Name, origin); err != nil {
			return err
		}
	case s.Runtime.Kube != nil:
		if err := s.Runtime.Kube.validate(origin); err != nil {
			return err
		}
	}
	if err := s.Desired.Validate(origin, s.Runtime.Kind); err != nil {
		return err
	}
	return validateDependsOn(s.DependsOn)
}

// validateHome: a service with a directory names its service root (and
// a well-formed group, when the root has group levels: the host agent
// checks the levels against the root's pattern); any other has neither.
func (s Spec) validateHome(origin Origin) error {
	need := NeedsHome(origin, s.Runtime.Kind)
	switch {
	case need && s.Home == "":
		return validate.Invalid("a %s %s service lives in a service root: set home (e.g. services)", origin, s.Runtime.Kind)
	case !need && (s.Home != "" || s.Group != ""):
		return validate.Invalid("a %s %s service has no service directory: leave home and group empty", origin, s.Runtime.Kind)
	case !need:
		return nil
	}
	if err := validate.ServiceHome(s.Home); err != nil {
		return err
	}
	if s.Group != "" {
		return validate.ServiceGroup(s.Group)
	}
	return nil
}

// Origins lists the valid origins.
var Origins = map[Origin]bool{OriginManaged: true, OriginAdopted: true, OriginRegistered: true}

// validate checks exactly the branch of Kind is set.
func (r RuntimeSpec) validate() error {
	switch r.Kind {
	case RuntimeSystemd:
		if r.Systemd == nil || r.Docker != nil || r.Kube != nil {
			return validate.Invalid("a systemd service has its systemd part only")
		}
		return nil
	case RuntimeDocker:
		if r.Docker == nil || r.Systemd != nil || r.Kube != nil {
			return validate.Invalid("a docker service has its docker part only")
		}
		if d := r.Docker; d.Project != "" {
			if d.Container != "" || d.ID != "" || d.Restart != "" || d.Created() {
				return validate.Invalid("a compose project service names its project only")
			}
			return validate.ComposeProject(d.Project)
		}
		if err := validate.ContainerName(r.Docker.Container); err != nil {
			return err
		}
		if !restartPolicyRe.MatchString(r.Docker.Restart) {
			return validate.Invalid("invalid restart policy %q (no|always|unless-stopped|on-failure[:N])", r.Docker.Restart)
		}
		if r.Docker.ID == "" {
			return nil
		}
		return validate.ContainerID(r.Docker.ID)
	case RuntimeKube:
		if r.Kube == nil || r.Systemd != nil || r.Docker != nil {
			return validate.Invalid("a kube service has its kube part only")
		}
		return nil
	}
	return validate.Invalid("invalid runtime %q (systemd|docker|kube)", r.Kind)
}

// validate checks a systemd service for origin (the matrix of
// docs/architecture/modules.md §1.3): every service names its unit.
func (s *SystemdSpec) validate(name string, origin Origin) error {
	switch origin {
	case OriginManaged, OriginAdopted:
		if err := s.Run.validate(); err != nil {
			return err
		}
		if err := s.Exec.validate(); err != nil {
			return err
		}
		if origin == OriginManaged && s.Unit.Name != UnitName(name) {
			return validate.Invalid("a managed service's unit is %s", UnitName(name))
		}
		if origin == OriginAdopted {
			if err := validate.UnitName(s.Unit.Name); err != nil {
				return err
			}
		}
		if err := s.Unit.validate(); err != nil {
			return err
		}
		if err := validateCredentials(s.Credentials, len(s.Exec.Argv)); err != nil {
			return err
		}
	case OriginRegistered:
		if s.Run != (RunIdentity{}) {
			if err := s.Run.validate(); err != nil {
				return err
			}
		}
		if len(s.Exec.Argv) > 0 || len(s.Exec.Env) > 0 || len(s.Exec.EnvPaths) > 0 || (s.Exec.WorkingDir != "" && s.Exec.WorkingDir != ".") {
			return validate.Invalid("a registered service has no exec: AirCreach does not start it")
		}
		if err := validate.UnitName(s.Unit.Name); err != nil {
			return err
		}
		if s.Unit.Restart != "" || s.Unit.RestartSec != 0 || s.Unit.Hardening != "" || len(s.Unit.ReadWritePaths) > 0 {
			return validate.Invalid("a registered service has no unit configuration: AirCreach does not render it")
		}
		if len(s.Credentials) > 0 {
			return validate.Invalid("a registered service cannot receive credentials: AirCreach does not deliver to what it does not run")
		}
	}
	return nil
}

func (r RunIdentity) validate() error {
	if err := validate.UserName(r.User, "run user"); err != nil {
		return err
	}
	return validate.UserName(r.Group, "run group")
}

func (e Exec) validate() error {
	if len(e.Argv) == 0 || len(e.Argv) > 64 {
		return validate.Invalid("exec argv must have 1..64 arguments")
	}
	for i, a := range e.Argv {
		if err := validate.NoControl(a, "exec argument"); err != nil {
			return err
		}
		if len(a) > 4096 || (i == 0 && a == "") {
			return validate.Invalid("invalid exec argument %d", i)
		}
	}
	if bin := e.Argv[0]; strings.HasPrefix(bin, "/") {
		if err := validate.AbsPath(bin); err != nil {
			return err
		}
	} else if err := validate.RelPath(bin, false); err != nil {
		return validate.Invalid("exec argv[0] must be absolute or relative to the service directory")
	}
	for i := 1; i < len(e.Argv); i++ {
		a := e.Argv[i]
		if secretFlagRe.MatchString(a) || a == "-t" {
			if strings.Contains(a, "=") || i+1 < len(e.Argv) {
				return validate.Unsafe("exec argument %d passes a secret on the command line; use credentials (deliver arg:N)", i)
			}
		}
	}
	if err := validate.RelPath(e.WorkingDir, true); err != nil {
		return err
	}
	for k, v := range e.EnvPaths {
		if !EnvPathKeys[k] {
			return validate.Invalid("unsupported env path key %q", k)
		}
		if err := validate.RelPath(v, true); err != nil {
			return err
		}
	}
	for k, v := range e.Env {
		if !envKeyRe.MatchString(k) || EnvPathKeys[k] {
			return validate.Invalid("invalid environment key %q", k)
		}
		if secretKeyRe.MatchString(k) {
			return validate.Unsafe("environment variable %s looks like a secret; use credentials (deliver env:%s)", k, k)
		}
		if err := validate.NoControl(v, "environment value"); err != nil {
			return err
		}
		if len(v) > 4096 {
			return validate.Invalid("environment value of %s too long", k)
		}
	}
	return nil
}

func (u UnitConfig) validate() error {
	if !Restarts[u.Restart] {
		return validate.Invalid("invalid restart %q", u.Restart)
	}
	if u.RestartSec < 1 || u.RestartSec > 600 {
		return validate.Invalid("restart_sec must be 1..600")
	}
	if u.Hardening != HardeningStrict && u.Hardening != HardeningRelaxed {
		return validate.Invalid("invalid hardening %q (strict|relaxed)", u.Hardening)
	}
	if len(u.ReadWritePaths) > 32 {
		return validate.Invalid("at most 32 read_write_paths")
	}
	for _, p := range u.ReadWritePaths {
		if err := validate.RelPath(p, false); err != nil {
			return err
		}
	}
	return nil
}

func validateCredentials(cs []Credential, argc int) error {
	if len(cs) > 16 {
		return validate.Invalid("at most 16 credentials")
	}
	seen := map[string]bool{}
	for _, c := range cs {
		if !credNameRe.MatchString(c.Name) || seen[c.Name] {
			return validate.Invalid("invalid or duplicate credential name %q", c.Name)
		}
		seen[c.Name] = true
		if _, err := secretref.Parse(c.Ref); err != nil {
			return validate.Invalid("credential %s: %v", c.Name, err)
		}
		switch {
		case c.Deliver == "file":
		case strings.HasPrefix(c.Deliver, "env:"):
			k := strings.TrimPrefix(c.Deliver, "env:")
			if !envKeyRe.MatchString(k) || EnvPathKeys[k] {
				return validate.Invalid("credential %s: invalid environment key %q", c.Name, k)
			}
		case strings.HasPrefix(c.Deliver, "arg:"):
			n, err := strconv.Atoi(strings.TrimPrefix(c.Deliver, "arg:"))
			if err != nil || n < 1 || n >= argc {
				return validate.Invalid("credential %s: arg index must name an existing argument (1..%d)", c.Name, argc-1)
			}
		default:
			return validate.Invalid("credential %s: deliver must be file, env:KEY or arg:N", c.Name)
		}
	}
	return nil
}

func validateDependsOn(ds []string) error {
	if len(ds) > 16 {
		return validate.Invalid("at most 16 depends_on entries")
	}
	for _, r := range ds {
		if r == "" || len(r) > 255 {
			return validate.Invalid("depends_on entries must be 1..255 bytes")
		}
		if err := validate.NoControl(r, "depends_on"); err != nil {
			return err
		}
	}
	return nil
}

func itoa(n int) string { return strconv.Itoa(n) }
