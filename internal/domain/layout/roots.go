package layout

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// A service root is a directory whose entries are services, laid out by
// one fixed pattern: {service} (a service per entry), {group}/{service}
// or {group}/{group}/{service} (group levels first; a group is never a
// service). A managed root lies at <root>/<name> and holds the
// directories of the services AirCreach creates there (spec home); a
// watch root may lie anywhere outside .airctl and is only scanned (the
// monitor reports what no service covers as information).
//
// The one builtin root is "services" (managed, {service}, monitored by
// default). Every other root is the operator's: install creates none,
// and a root's directory is made by the first service created in it.

// Root patterns.
const (
	PatternService = "{service}"
	PatternGroup   = "{group}/{service}"
	PatternGroup2  = "{group}/{group}/{service}"
)

// ServiceRootMode says what a service root is for.
type ServiceRootMode string

// Root modes.
const (
	RootManaged ServiceRootMode = "managed" // services may be created in it; unregistered entries are warnings
	RootWatch   ServiceRootMode = "watch"   // scanned only; unregistered entries are information
)

// BuiltinRoot is the name of the one builtin service root.
const BuiltinRoot = "services"

// MaxRoots bounds the configured service roots.
const MaxRoots = 32

// MaxIgnore bounds one root's ignore patterns.
const MaxIgnore = 32

// DefaultIgnore are the patterns every root ignores unless configured
// otherwise: hidden entries and the usual notes beside services.
var DefaultIgnore = []string{".*", "README*", "readme*", "*.md", "LICENSE*", "NOTICE*"}

// ServiceRoot is one directory of services and its rules.
type ServiceRoot struct {
	Name           string          `json:"name"`
	Path           string          `json:"path"`
	Pattern        string          `json:"pattern"`
	Mode           ServiceRootMode `json:"mode"`
	MonitorDefault bool            `json:"monitor_default"`
	Ignore         []string        `json:"ignore"`
	Builtin        bool            `json:"builtin"`
}

// Home is <root>/<name>: where a managed root lies.
func (l Layout) Home(name string) string { return path.Join(l.Root, name) }

// Builtin is the builtin root of the tree.
func (l Layout) Builtin() ServiceRoot {
	return ServiceRoot{Name: BuiltinRoot, Path: l.Home(BuiltinRoot), Pattern: PatternService, Mode: RootManaged,
		MonitorDefault: true, Ignore: slices.Clone(DefaultIgnore), Builtin: true}
}

// DefaultRoots are the roots of a fresh install: the builtin one only.
func (l Layout) DefaultRoots() []ServiceRoot { return []ServiceRoot{l.Builtin()} }

// GroupDepth is the number of group levels of the pattern.
func (r ServiceRoot) GroupDepth() int { return strings.Count(r.Pattern, "{group}") }

// Depth is the number of levels below the root down to a service.
func (r ServiceRoot) Depth() int { return r.GroupDepth() + 1 }

// Ignored reports whether an entry named name is ignored at any level.
func (r ServiceRoot) Ignored(name string) bool {
	for _, p := range r.Ignore {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

// Dir is the directory of service name in group (validated: the group
// has exactly the pattern's levels).
func (r ServiceRoot) Dir(group, name string) (string, error) {
	if err := r.Fits(group); err != nil {
		return "", err
	}
	return path.Join(r.Path, group, name), nil
}

// Fits checks a group against the pattern's levels.
func (r ServiceRoot) Fits(group string) error {
	want := r.GroupDepth()
	if group != "" {
		if err := validate.ServiceGroup(group); err != nil {
			return err
		}
	}
	if got := validate.GroupDepth(group); got != want {
		return validate.Invalid("service root %s is laid out %s: a service there needs %d group level(s), not %d", r.Name, r.Pattern, want, got)
	}
	return nil
}

// Normalize fills the defaults of a configured root: the path of a
// managed root, the default ignore patterns, the builtin flag.
func (l Layout) Normalize(r ServiceRoot) ServiceRoot {
	if r.Pattern == "" {
		r.Pattern = PatternService
	}
	if r.Path == "" {
		r.Path = l.Home(r.Name)
	}
	r.Path = path.Clean(r.Path)
	if r.Ignore == nil {
		r.Ignore = slices.Clone(DefaultIgnore)
	}
	r.Builtin = r.Name == BuiltinRoot
	return r
}

// CheckRoots validates a whole configuration: the builtin root as it is
// (only its monitor default and ignore patterns may change), unique
// names, a managed root at <root>/<name>, a watch root anywhere outside
// .airctl, no root inside or around another, a known pattern and mode,
// well-formed ignore patterns.
func (l Layout) CheckRoots(roots []ServiceRoot) error {
	if len(roots) > MaxRoots {
		return validate.Invalid("at most %d service roots", MaxRoots)
	}
	seen := map[string]bool{}
	builtin := false
	for i, r := range roots {
		if err := validate.ServiceHome(r.Name); err != nil {
			return err
		}
		if seen[r.Name] {
			return validate.Invalid("service root %s listed twice", r.Name)
		}
		seen[r.Name] = true
		switch r.Pattern {
		case PatternService, PatternGroup, PatternGroup2:
		default:
			return validate.Invalid("service root %s: invalid pattern %q (%s|%s|%s)", r.Name, r.Pattern, PatternService, PatternGroup, PatternGroup2)
		}
		if err := validate.AbsPath(r.Path); err != nil || path.Clean(r.Path) != r.Path || r.Path == "/" {
			return validate.Invalid("service root %s: path %q is not a clean absolute directory", r.Name, r.Path)
		}
		switch r.Mode {
		case RootManaged:
			if r.Path != l.Home(r.Name) {
				return validate.Invalid("managed service root %s lies at %s, not %s", r.Name, l.Home(r.Name), r.Path)
			}
		case RootWatch:
		default:
			return validate.Invalid("service root %s: invalid mode %q (managed|watch)", r.Name, r.Mode)
		}
		if validate.Within(l.Airctl(), r.Path) || validate.Within(r.Path, l.Airctl()) || r.Path == l.Root {
			return validate.Invalid("service root %s: %s overlaps AirCreach's own directory or is the root itself", r.Name, r.Path)
		}
		if len(r.Ignore) > MaxIgnore {
			return validate.Invalid("service root %s: at most %d ignore patterns", r.Name, MaxIgnore)
		}
		for _, p := range r.Ignore {
			if _, err := path.Match(p, ""); err != nil || p == "" || strings.Contains(p, "/") {
				return validate.Invalid("service root %s: invalid ignore pattern %q", r.Name, p)
			}
		}
		if r.Builtin != (r.Name == BuiltinRoot) {
			return validate.Invalid("service root %s: only %s is builtin", r.Name, BuiltinRoot)
		}
		if r.Builtin {
			builtin = true
			b := l.Builtin()
			if r.Path != b.Path || r.Pattern != b.Pattern || r.Mode != b.Mode {
				return validate.Invalid("the builtin service root %s stays at %s, %s, %s", BuiltinRoot, b.Path, b.Pattern, b.Mode)
			}
		}
		for _, o := range roots[:i] {
			if validate.Within(o.Path, r.Path) || validate.Within(r.Path, o.Path) {
				return validate.Invalid("service roots %s and %s overlap (%s, %s)", o.Name, r.Name, o.Path, r.Path)
			}
		}
	}
	if !builtin {
		return validate.Invalid("the builtin service root %s cannot be removed", BuiltinRoot)
	}
	return nil
}

// Find is the root named name.
func Find(roots []ServiceRoot, name string) (ServiceRoot, bool) {
	i := slices.IndexFunc(roots, func(r ServiceRoot) bool { return r.Name == name })
	if i < 0 {
		return ServiceRoot{}, false
	}
	return roots[i], true
}

// Managed is the managed root named name, or why there is none.
func Managed(roots []ServiceRoot, name string) (ServiceRoot, error) {
	r, ok := Find(roots, name)
	switch {
	case !ok:
		return r, validate.Invalid("no service root %s (see service discovery config)", name)
	case r.Mode != RootManaged:
		return r, validate.Invalid("service root %s is watched only: services cannot be created in it", name)
	}
	return r, nil
}

// String names a root for messages.
func (r ServiceRoot) String() string {
	return fmt.Sprintf("%s (%s, %s, %s)", r.Name, r.Path, r.Pattern, r.Mode)
}
