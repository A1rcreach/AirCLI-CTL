package service

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"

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
		return fault.User(fault.Invalid, "err.detail.service.service_names_airctl_airctl_reserved", nil, "service names airctl and airctl-* are reserved")
	}
	if len(s.ListenPorts) > 32 {
		return fault.User(fault.Invalid, "err.detail.service.too_many_listen_ports", nil, "too many listen_ports")
	}
	for _, p := range s.ListenPorts {
		if p < 1 || p > 65535 {
			return fault.User(fault.Invalid, "err.detail.service.listen_ports_invalid_port_d", map[string]string{"port": fmt.Sprint(p)}, "listen_ports: invalid port %d", p)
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
		return fault.User(fault.Invalid, "err.detail.service.invalid_origin_q", map[string]string{"origin": fmt.Sprint(origin)}, "invalid origin %q", origin)
	}
	if err := s.validateHome(origin); err != nil {
		return err
	}
	t, _ := Traits(s.Runtime.Kind) // known: the runtime part checked above
	if err := t.ValidateBranch(s, origin); err != nil {
		return err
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
		return fault.User(fault.Invalid, "err.detail.service.service_lives_managed_service_root_set", map[string]string{"origin": fmt.Sprint(origin), "runtime": fmt.Sprint(s.Runtime.Kind)}, "a %s %s service lives in a managed service root: set home", origin, s.Runtime.Kind)
	case !need && (s.Home != "" || s.Group != ""):
		return fault.User(fault.Invalid, "err.detail.service.service_service_directory_leave_home_group", map[string]string{"origin": fmt.Sprint(origin), "runtime": fmt.Sprint(s.Runtime.Kind)}, "a %s %s service has no service directory: leave home and group empty", origin, s.Runtime.Kind)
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
var Origins = func() map[Origin]bool {
	out := map[Origin]bool{}
	for _, o := range runtimes.Origins {
		out[Origin(o)] = true
	}
	return out
}()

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
			return fault.User(fault.Invalid, "err.detail.service.managed_service_s_unit", map[string]string{"value": fmt.Sprint(UnitName(name))}, "a managed service's unit is %s", UnitName(name))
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
			return fault.User(fault.Invalid, "err.detail.service.registered_service_exec_aircreach_start", nil, "a registered service has no exec: AirCreach does not start it")
		}
		if err := validate.UnitName(s.Unit.Name); err != nil {
			return err
		}
		if s.Unit.Restart != "" || s.Unit.RestartSec != 0 || s.Unit.Hardening != "" || len(s.Unit.ReadWritePaths) > 0 {
			return fault.User(fault.Invalid, "err.detail.service.registered_service_unit_configuration_aircreach", nil, "a registered service has no unit configuration: AirCreach does not render it")
		}
		if len(s.Credentials) > 0 {
			return fault.User(fault.Invalid, "err.detail.service.registered_service_receive_credentials_aircreach", nil, "a registered service cannot receive credentials: AirCreach does not deliver to what it does not run")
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
		return fault.User(fault.Invalid, "err.detail.service.exec_argv_1_64_arguments", nil, "exec argv must have 1..64 arguments")
	}
	for i, a := range e.Argv {
		if err := validate.NoControl(a, "exec argument"); err != nil {
			return err
		}
		if len(a) > 4096 || (i == 0 && a == "") {
			return fault.User(fault.Invalid, "err.detail.service.invalid_exec_argument_d", map[string]string{"argument": fmt.Sprint(i)}, "invalid exec argument %d", i)
		}
	}
	if bin := e.Argv[0]; strings.HasPrefix(bin, "/") {
		if err := validate.AbsPath(bin); err != nil {
			return err
		}
	} else if err := validate.RelPath(bin, false); err != nil {
		return fault.User(fault.Invalid, "err.detail.service.exec_argv_0_absolute_relative_service", nil, "exec argv[0] must be absolute or relative to the service directory")
	}
	for i := 1; i < len(e.Argv); i++ {
		a := e.Argv[i]
		if secretFlagRe.MatchString(a) || a == "-t" {
			if strings.Contains(a, "=") || i+1 < len(e.Argv) {
				return fault.User(fault.SafetyCheck, "err.detail.service.exec_secret_arg", map[string]string{"index": strconv.Itoa(i)}, "exec argument %d passes a secret on the command line; use credentials (deliver arg:N)", i)
			}
		}
	}
	if err := validate.RelPath(e.WorkingDir, true); err != nil {
		return err
	}
	for k, v := range e.EnvPaths {
		if !EnvPathKeys[k] {
			return fault.User(fault.Invalid, "err.detail.service.unsupported_env_path_key_q", map[string]string{"key": fmt.Sprint(k)}, "unsupported env path key %q", k)
		}
		if err := validate.RelPath(v, true); err != nil {
			return err
		}
	}
	for k, v := range e.Env {
		if !envKeyRe.MatchString(k) || EnvPathKeys[k] {
			return fault.User(fault.Invalid, "err.detail.service.invalid_environment_key_q", map[string]string{"key": fmt.Sprint(k)}, "invalid environment key %q", k)
		}
		if secretKeyRe.MatchString(k) {
			return fault.User(fault.SafetyCheck, "err.detail.service.env_secret", map[string]string{"name": k}, "environment variable %s looks like a secret; use credentials (deliver env:%s)", k, k)
		}
		if err := validate.NoControl(v, "environment value"); err != nil {
			return err
		}
		if len(v) > 4096 {
			return fault.User(fault.Invalid, "err.detail.service.environment_value_of_s_too_long", map[string]string{"value": fmt.Sprint(k)}, "environment value of %s too long", k)
		}
	}
	return nil
}

func (u UnitConfig) validate() error {
	if !Restarts[u.Restart] {
		return fault.User(fault.Invalid, "err.detail.service.invalid_restart_q", map[string]string{"restart": fmt.Sprint(u.Restart)}, "invalid restart %q", u.Restart)
	}
	if u.RestartSec < 1 || u.RestartSec > 600 {
		return fault.User(fault.Invalid, "err.detail.service.restart_sec_must_be_1_600", nil, "restart_sec must be 1..600")
	}
	if u.Hardening != HardeningStrict && u.Hardening != HardeningRelaxed {
		return fault.User(fault.Invalid, "err.detail.service.invalid_hardening_q_strict_relaxed", map[string]string{"hardening": fmt.Sprint(u.Hardening)}, "invalid hardening %q (strict|relaxed)", u.Hardening)
	}
	if len(u.ReadWritePaths) > 32 {
		return fault.User(fault.Invalid, "err.detail.service.at_most_32_read_write_paths", nil, "at most 32 read_write_paths")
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
		return fault.User(fault.Invalid, "err.detail.service.at_most_16_credentials", nil, "at most 16 credentials")
	}
	seen := map[string]bool{}
	for _, c := range cs {
		if !credNameRe.MatchString(c.Name) || seen[c.Name] {
			return fault.User(fault.Invalid, "err.detail.service.invalid_or_duplicate_credential_name_q", map[string]string{"name": fmt.Sprint(c.Name)}, "invalid or duplicate credential name %q", c.Name)
		}
		seen[c.Name] = true
		if _, err := secretref.Parse(c.Ref); err != nil {
			return err
		}
		switch {
		case c.Deliver == "file":
		case strings.HasPrefix(c.Deliver, "env:"):
			k := strings.TrimPrefix(c.Deliver, "env:")
			if !envKeyRe.MatchString(k) || EnvPathKeys[k] {
				return fault.User(fault.Invalid, "err.detail.service.credential_s_invalid_environment_key_q", map[string]string{"credential": fmt.Sprint(c.Name), "key": fmt.Sprint(k)}, "credential %s: invalid environment key %q", c.Name, k)
			}
		case strings.HasPrefix(c.Deliver, "arg:"):
			n, err := strconv.Atoi(strings.TrimPrefix(c.Deliver, "arg:"))
			if err != nil || n < 1 || n >= argc {
				return fault.User(fault.Invalid, "err.detail.service.credential_arg_index_name_existing_argument", map[string]string{"credential": fmt.Sprint(c.Name), "value": fmt.Sprint(argc - 1)}, "credential %s: arg index must name an existing argument (1..%d)", c.Name, argc-1)
			}
		default:
			return fault.User(fault.Invalid, "err.detail.service.credential_deliver_file_env_key_arg", map[string]string{"credential": fmt.Sprint(c.Name)}, "credential %s: deliver must be file, env:KEY or arg:N", c.Name)
		}
	}
	return nil
}

func validateDependsOn(ds []string) error {
	if len(ds) > 16 {
		return fault.User(fault.Invalid, "err.detail.service.at_most_16_depends_on_entries", nil, "at most 16 depends_on entries")
	}
	for _, r := range ds {
		if r == "" || len(r) > 255 {
			return fault.User(fault.Invalid, "err.detail.service.depends_entries_1_255_bytes", nil, "depends_on entries must be 1..255 bytes")
		}
		if err := validate.NoControl(r, "depends_on"); err != nil {
			return err
		}
	}
	return nil
}

func itoa(n int) string { return strconv.Itoa(n) }
