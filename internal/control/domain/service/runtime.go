package service

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// RuntimeTraits is one runtime's part of the runtime-independent rules
// of a contract (a strategy the rules look up by kind instead of
// branching on it): which branch of RuntimeSpec is its, how that branch
// is checked and normalized, what identifies its object, what a
// registration of it carries to the host agent. The facts both planes
// share (enabled state, plainness, service directory, artifact) come
// from internal/runtimes. The branches themselves stay typed
// (SystemdSpec, DockerSpec, KubeSpec): the security of a systemd
// service (run identity, grants, hardening, unit rendering) stays
// explicit in its own code, and a runtime's own operations are its
// extensions (api.Extensions), not traits.
type RuntimeTraits struct {
	Kind RuntimeKind
	// set reports whether the runtime's branch is set.
	set func(RuntimeSpec) bool
	// checkRef checks the branch's object reference (Kind's branch set).
	checkRef func(RuntimeSpec) error
	// check checks the branch for origin.
	check func(s Spec, origin Origin) error
	// normalize fills the branch's defaults for origin.
	normalize func(s *Spec, origin Origin, d Defaults)
	// identity is the identity of the object a plan step expects.
	identity func(Spec) string
	// dirs are the subdirectories of the service directory a
	// registration of origin asks the host agent to ensure.
	dirs func(s Spec, origin Origin) []string
	// program is the absolute program the artifact runs, its service
	// directory dir ("" when there is none).
	program func(s Spec, origin Origin, dir string) string
}

var traits = []RuntimeTraits{
	{
		Kind:     RuntimeSystemd,
		set:      func(r RuntimeSpec) bool { return r.Systemd != nil },
		checkRef: func(RuntimeSpec) error { return nil },
		check:    func(s Spec, origin Origin) error { return s.Runtime.Systemd.validate(s.Name, origin) },
		normalize: func(s *Spec, origin Origin, d Defaults) {
			s.Runtime.Systemd.normalize(s.Name, origin, d.Ops)
		},
		identity: func(Spec) string { return "" }, // a unit's state is not an owned object
		dirs: func(s Spec, origin Origin) []string {
			if !runtimes.Renders(string(origin), runtimes.Systemd) {
				return []string{}
			}
			return subDirs(*s.Runtime.Systemd)
		},
		program: func(s Spec, origin Origin, dir string) string {
			if !runtimes.Renders(string(origin), runtimes.Systemd) || dir == "" {
				return ""
			}
			return BinaryPath(dir, s)
		},
	},
	{
		Kind:     RuntimeDocker,
		set:      func(r RuntimeSpec) bool { return r.Docker != nil },
		checkRef: checkDockerRef,
		check:    func(s Spec, origin Origin) error { return s.Runtime.Docker.validate(s.Name, origin) },
		normalize: func(s *Spec, origin Origin, _ Defaults) {
			s.Runtime.Docker.normalize(s.Name, origin)
		},
		identity: func(s Spec) string { return s.Runtime.Docker.ID },
		dirs: func(s Spec, origin Origin) []string {
			if origin != OriginManaged {
				return []string{}
			}
			return nonNil(s.Runtime.Docker.BindDirs())
		},
		program: func(Spec, Origin, string) string { return "" },
	},
	{
		Kind:      RuntimeKube,
		set:       func(r RuntimeSpec) bool { return r.Kube != nil },
		checkRef:  func(RuntimeSpec) error { return nil },
		check:     func(s Spec, origin Origin) error { return s.Runtime.Kube.validate(origin) },
		normalize: func(s *Spec, _ Origin, _ Defaults) { s.Runtime.Kube.normalize() },
		identity:  func(s Spec) string { return s.Runtime.Kube.UID },
		dirs:      func(Spec, Origin) []string { return []string{} },
		program:   func(Spec, Origin, string) string { return "" },
	},
}

// Traits is the traits of kind.
func Traits(kind RuntimeKind) (RuntimeTraits, bool) {
	i := slices.IndexFunc(traits, func(t RuntimeTraits) bool { return t.Kind == kind })
	if i < 0 {
		return RuntimeTraits{}, false
	}
	return traits[i], true
}

// AllTraits lists the traits of every runtime (a test holds them to
// internal/runtimes).
func AllTraits() []RuntimeTraits { return slices.Clone(traits) }

// NeedsHome reports whether a service of origin there lives in a managed
// service root.
func (t RuntimeTraits) NeedsHome(origin Origin) bool {
	return runtimes.NeedsHome(string(origin), string(t.Kind))
}

// EnabledRequired reports whether a service of origin there declares its
// enabled state.
func (t RuntimeTraits) EnabledRequired(origin Origin) bool {
	return runtimes.EnabledRequired(string(origin), string(t.Kind))
}

// Renders reports whether airctl renders an artifact for a service of
// origin there.
func (t RuntimeTraits) Renders(origin Origin) bool {
	return runtimes.Renders(string(origin), string(t.Kind))
}

// Identity is the identity of the object of s a plan step expects.
func (t RuntimeTraits) Identity(s Spec) string { return t.identity(s) }

// RegistrationDirs are the subdirectories a registration of s with
// origin asks the host agent to ensure (relative, parents first).
func (t RuntimeTraits) RegistrationDirs(s Spec, origin Origin) []string { return t.dirs(s, origin) }

// Program is the absolute program the artifact of s runs ("" when none),
// dir its service directory.
func (t RuntimeTraits) Program(s Spec, origin Origin, dir string) string {
	return t.program(s, origin, dir)
}

// ValidateBranch checks the runtime's branch of s for origin.
func (t RuntimeTraits) ValidateBranch(s Spec, origin Origin) error { return t.check(s, origin) }

// NeedsHome reports whether a service of origin on runtime has a
// directory in a managed service root (internal/runtimes).
func NeedsHome(origin Origin, runtime RuntimeKind) bool {
	return runtimes.NeedsHome(string(origin), string(runtime))
}

// validate checks exactly the branch of Kind is set, and its reference.
func (r RuntimeSpec) validate() error {
	t, ok := Traits(r.Kind)
	if !ok {
		return fault.User(fault.Invalid, "err.detail.service.invalid_runtime_q_s", map[string]string{"runtime": fmt.Sprint(r.Kind), "value": fmt.Sprint(strings.Join(runtimes.Kinds(), "|"))}, "invalid runtime %q (%s)", r.Kind, strings.Join(runtimes.Kinds(), "|"))
	}
	for _, o := range traits {
		if o.set(r) != (o.Kind == r.Kind) {
			return fault.User(fault.Invalid, "err.detail.service.service_part", map[string]string{"runtime": fmt.Sprint(r.Kind), "part": fmt.Sprint(r.Kind)}, "a %s service has its %s part only", r.Kind, r.Kind)
		}
	}
	return t.checkRef(r)
}

func checkDockerRef(r RuntimeSpec) error {
	d := r.Docker
	if d.Project != "" {
		if d.Container != "" || d.ID != "" || d.Restart != "" || d.Created() {
			return fault.User(fault.Invalid, "err.detail.service.compose_project_service_names_project", nil, "a compose project service names its project only")
		}
		return validate.ComposeProject(d.Project)
	}
	if err := validate.ContainerName(d.Container); err != nil {
		return err
	}
	if !restartPolicyRe.MatchString(d.Restart) {
		return fault.User(fault.Invalid, "err.detail.service.invalid_restart_policy_always_unless_stopped", map[string]string{"policy": fmt.Sprint(d.Restart)}, "invalid restart policy %q (no|always|unless-stopped|on-failure[:N])", d.Restart)
	}
	if d.ID == "" {
		return nil
	}
	return validate.ContainerID(d.ID)
}

// subDirs lists the subdirectories a systemd contract needs inside its
// service directory, relative and parents first.
func subDirs(sd SystemdSpec) []string {
	set := map[string]bool{}
	add := func(rel string) {
		if rel == "" || rel == "." {
			return
		}
		cur := ""
		for _, c := range strings.Split(rel, "/") {
			cur = path.Join(cur, c)
			set[cur] = true
		}
	}
	for _, d := range sd.Unit.ReadWritePaths {
		add(d)
	}
	add(sd.Exec.WorkingDir)
	for _, v := range sd.Exec.EnvPaths {
		add(v)
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if strings.Count(out[i], "/") != strings.Count(out[j], "/") {
			return strings.Count(out[i], "/") < strings.Count(out[j], "/")
		}
		return out[i] < out[j]
	})
	return out
}

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}
