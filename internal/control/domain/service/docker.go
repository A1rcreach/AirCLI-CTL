package service

import (
	"path"
	"regexp"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// DockerPort publishes a container port on the host (HostIP "" = every
// address).
type DockerPort struct {
	Container int    `json:"container"`
	Host      int    `json:"host"`
	Proto     string `json:"proto"` // tcp|udp
	HostIP    string `json:"host_ip,omitempty"`
}

// DockerMount mounts a bind (Source relative to the service directory,
// created at install) or a named volume (Source the volume) at Target.
type DockerMount struct {
	Type     string `json:"type"` // bind|volume
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

var (
	dockerUserRe   = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.-]{0,31}(:[a-z0-9_][a-z0-9_.-]{0,31})?$`)
	dockerVolumeRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
)

// Created reports whether the spec describes a container airctl creates
// (a managed Docker service: an image is named).
func (d DockerSpec) Created() bool {
	return d.Image != "" || len(d.Command) > 0 || len(d.Env) > 0 || d.User != "" || len(d.Ports) > 0 || len(d.Mounts) > 0
}

// BindDirs are the bind sources: the subdirectories of the service
// directory install creates.
func (d DockerSpec) BindDirs() []string {
	var out []string
	for _, m := range d.Mounts {
		if m.Type == "bind" && !slices.Contains(out, m.Source) {
			out = append(out, m.Source)
		}
	}
	return out
}

func (d *DockerSpec) normalize(name string, origin Origin) {
	if origin != OriginManaged {
		return
	}
	if d.Container == "" {
		d.Container = name
	}
	if d.Restart == "" {
		d.Restart = "unless-stopped"
	}
	if d.Command == nil {
		d.Command = []string{}
	}
	if d.Env == nil {
		d.Env = map[string]string{}
	}
	if d.Ports == nil {
		d.Ports = []DockerPort{}
	}
	if d.Mounts == nil {
		d.Mounts = []DockerMount{}
	}
	for i := range d.Ports {
		if d.Ports[i].Proto == "" {
			d.Ports[i].Proto = "tcp"
		}
	}
}

// validate checks the container for origin: a managed one is created by
// airctl from its image (named like the service, plain variables only,
// binds inside the service directory); a registered or adopted one only
// names the container it is.
func (d DockerSpec) validate(name string, origin Origin) error {
	if origin == OriginManaged && d.Project != "" {
		return validate.Invalid("a compose project is registered or adopted: AirCreach does not bring projects up")
	}
	if origin != OriginManaged {
		if d.Created() {
			return validate.Invalid("a registered or adopted container has no image, command, env, user, ports or mounts: AirCreach did not create it")
		}
		return nil
	}
	if d.Container != name {
		return validate.Invalid("a managed container is named like its service (%s)", name)
	}
	if err := validate.ImageRef(d.Image); err != nil {
		return err
	}
	if len(d.Command) > 64 {
		return validate.Invalid("at most 64 command arguments")
	}
	for i, a := range d.Command {
		if err := validate.NoControl(a, "command argument"); err != nil {
			return err
		}
		if len(a) > 4096 {
			return validate.Invalid("command argument %d too long", i)
		}
		if secretFlagRe.MatchString(a) {
			return validate.Unsafe("command argument %d passes a secret on the command line", i)
		}
	}
	if d.User != "" && !dockerUserRe.MatchString(d.User) {
		return validate.Invalid("invalid container user (name or uid, optionally :group)")
	}
	if len(d.Env) > 64 {
		return validate.Invalid("at most 64 environment variables")
	}
	for k, v := range d.Env {
		if !envKeyRe.MatchString(k) {
			return validate.Invalid("invalid environment key %q", k)
		}
		if secretKeyRe.MatchString(k) {
			return validate.Unsafe("environment variable %s looks like a secret; a container gets no secret through its environment", k)
		}
		if err := validate.NoControl(v, "environment value"); err != nil {
			return err
		}
		if len(v) > 4096 {
			return validate.Invalid("environment value of %s too long", k)
		}
	}
	if len(d.Ports) > 32 {
		return validate.Invalid("at most 32 ports")
	}
	seen := map[string]bool{}
	for _, p := range d.Ports {
		switch {
		case p.Container < 1 || p.Container > 65535 || p.Host < 1 || p.Host > 65535:
			return validate.Invalid("ports are 1..65535")
		case p.Proto != "tcp" && p.Proto != "udp":
			return validate.Invalid("invalid port protocol %q (tcp|udp)", p.Proto)
		}
		if p.HostIP != "" {
			if err := validate.IP(p.HostIP, "host address"); err != nil {
				return err
			}
		}
		key := p.HostIP + "/" + p.Proto + "/" + itoa(p.Host)
		if seen[key] {
			return validate.Invalid("host port %d/%s published twice", p.Host, p.Proto)
		}
		seen[key] = true
	}
	if len(d.Mounts) > 32 {
		return validate.Invalid("at most 32 mounts")
	}
	targets := map[string]bool{}
	for _, m := range d.Mounts {
		switch m.Type {
		case "bind":
			if err := validate.RelPath(m.Source, false); err != nil {
				return validate.Invalid("a bind source is relative to the service directory")
			}
		case "volume":
			if !dockerVolumeRe.MatchString(m.Source) {
				return validate.Invalid("invalid volume name %q", m.Source)
			}
		default:
			return validate.Invalid("invalid mount type %q (bind|volume)", m.Type)
		}
		if !path.IsAbs(m.Target) || path.Clean(m.Target) != m.Target || m.Target == "/" {
			return validate.Invalid("a mount target is a clean absolute path other than /")
		}
		if targets[m.Target] {
			return validate.Invalid("mount target %s used twice", m.Target)
		}
		targets[m.Target] = true
	}
	return nil
}
