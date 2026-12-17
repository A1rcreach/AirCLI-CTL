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
// service). A managed root lies anywhere below the install root (outside
// .airctl) and holds the directories of the services AirCreach creates
// there (spec home: the root's name); a watch root may lie anywhere
// outside .airctl and is only scanned (the monitor reports what no
// service covers as information).
//
// The configuration is a list of roots (a Catalog): exactly one managed
// root is the default (where a service that names no home lives); a
// builtin root is protected (it cannot be removed and stays managed at
// its path). Which roots a fresh install has is the bootstrap's
// decision (DefaultRoots), made in app/layout and app/install only: no
// other package names BuiltinRoot or DefaultRoots (archtest rule
// "root-bootstrap"); they read the configured Catalog.

// Root patterns.
const (
	PatternService = "{service}"
	PatternGroup   = "{group}/{service}"
	PatternGroup2  = "{group}/{group}/{service}"
)

// Patterns lists the root patterns.
var Patterns = []string{PatternService, PatternGroup, PatternGroup2}

// ServiceRootMode says what a service root is for.
type ServiceRootMode string

// Root modes.
const (
	RootManaged ServiceRootMode = "managed" // services may be created in it; unregistered entries are warnings
	RootWatch   ServiceRootMode = "watch"   // scanned only; unregistered entries are information
)

// BuiltinRoot is the name of the root a fresh install creates (bootstrap
// only: app/layout and app/install).
const BuiltinRoot = "services"

// MaxRoots bounds the configured service roots.
const MaxRoots = 32

// MaxIgnore bounds one root's ignore patterns.
const MaxIgnore = 32

// DefaultIgnore are the patterns a root ignores unless configured
// otherwise: hidden entries and the usual notes beside services.
var DefaultIgnore = []string{".*", "README*", "readme*", "*.md", "LICENSE*", "NOTICE*"}

// TopIgnore are the entries directly under the install root the layout
// check never reports: hidden entries and the usual notes. It is the
// install root's own rule, independent of any service root's patterns.
var TopIgnore = []string{".*", "README*", "readme*", "*.md", "LICENSE*", "NOTICE*", "lost+found"}

// TopIgnored reports whether an entry named name directly under the
// install root is ignored by TopIgnore.
func TopIgnored(name string) bool { return matchAny(TopIgnore, name) }

// ServiceRoot is one directory of services and its rules.
type ServiceRoot struct {
	Name           string          `json:"name"`
	Path           string          `json:"path"`
	Pattern        string          `json:"pattern"`
	Mode           ServiceRootMode `json:"mode"`
	MonitorDefault bool            `json:"monitor_default"`
	Ignore         []string        `json:"ignore"`
	// Default marks the one managed root a service naming no home lives in.
	Default bool `json:"default"`
	// Builtin marks a protected root: it cannot be removed, stays managed
	// and keeps its path (install made its directory).
	Builtin bool `json:"builtin"`
}

// Home is <root>/<name>: where a managed root lies unless configured
// elsewhere.
func (l Layout) Home(name string) string { return path.Join(l.Root, name) }

// DefaultRoots are the roots of a fresh install: the builtin root, the
// default one (bootstrap only).
func DefaultRoots(l Layout) []ServiceRoot {
	return []ServiceRoot{{Name: BuiltinRoot, Path: l.Home(BuiltinRoot), Pattern: PatternService, Mode: RootManaged,
		MonitorDefault: true, Ignore: slices.Clone(DefaultIgnore), Default: true, Builtin: true}}
}

// GroupDepth is the number of group levels of the pattern.
func (r ServiceRoot) GroupDepth() int { return strings.Count(r.Pattern, "{group}") }

// Depth is the number of levels below the root down to a service.
func (r ServiceRoot) Depth() int { return r.GroupDepth() + 1 }

// Ignored reports whether an entry named name is ignored at any level.
func (r ServiceRoot) Ignored(name string) bool { return matchAny(r.Ignore, name) }

func matchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
	}
	return false
}

// Dir is the directory of service name in group (validated: the group
// has exactly the pattern's levels). It is the one place a service
// directory is computed.
func (r ServiceRoot) Dir(group, name string) (string, error) {
	if err := r.Fits(group); err != nil {
		return "", err
	}
	if err := validate.ServiceName(name); err != nil {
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
// managed root (<root>/<name>), the pattern, the default ignore
// patterns. Default and Builtin are left as given: the caller decides
// them (Builtin is never the client's to set).
func (l Layout) Normalize(r ServiceRoot) ServiceRoot {
	if r.Pattern == "" {
		r.Pattern = PatternService
	}
	if r.Path == "" && r.Mode == RootManaged {
		r.Path = l.Home(r.Name)
	}
	if r.Path != "" {
		r.Path = path.Clean(r.Path)
	}
	if r.Ignore == nil {
		r.Ignore = slices.Clone(DefaultIgnore)
	}
	return r
}

// CheckRoots validates a whole configuration: unique names, a known
// pattern and mode, a managed root below the install root and a watch
// root anywhere (neither in or around .airctl, the install root itself
// or another root), well-formed ignore patterns and exactly one default
// root, a managed one. A builtin root stays managed.
func (l Layout) CheckRoots(roots []ServiceRoot) error {
	if len(roots) > MaxRoots {
		return validate.Invalid("at most %d service roots", MaxRoots)
	}
	seen := map[string]bool{}
	defaults := 0
	for i, r := range roots {
		if err := validate.ServiceHome(r.Name); err != nil {
			return err
		}
		if seen[r.Name] {
			return validate.Invalid("service root %s listed twice", r.Name)
		}
		seen[r.Name] = true
		if !slices.Contains(Patterns, r.Pattern) {
			return validate.Invalid("service root %s: invalid pattern %q (%s)", r.Name, r.Pattern, strings.Join(Patterns, "|"))
		}
		if err := validate.AbsPath(r.Path); err != nil || path.Clean(r.Path) != r.Path || r.Path == "/" {
			return validate.Invalid("service root %s: path %q is not a clean absolute directory", r.Name, r.Path)
		}
		switch r.Mode {
		case RootManaged:
			if !validate.Within(l.Root, r.Path) {
				return validate.Invalid("managed service root %s: %s is not below the install root %s (AirCreach makes service directories in its own tree only)", r.Name, r.Path, l.Root)
			}
		case RootWatch:
			if r.Builtin {
				return validate.Invalid("the builtin service root %s stays managed", r.Name)
			}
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
		if r.Default {
			if r.Mode != RootManaged {
				return validate.Invalid("the default service root %s must be managed", r.Name)
			}
			defaults++
		}
		for _, o := range roots[:i] {
			if validate.Within(o.Path, r.Path) || validate.Within(r.Path, o.Path) {
				return validate.Invalid("service roots %s and %s overlap (%s, %s)", o.Name, r.Name, o.Path, r.Path)
			}
		}
	}
	if defaults != 1 {
		return validate.Invalid("exactly one managed service root is the default (%d are)", defaults)
	}
	return nil
}

// CheckChange validates replacing the configuration old with next
// beyond CheckRoots: every builtin root of old is in next, builtin, at
// its path; no other root becomes builtin.
func CheckChange(old, next []ServiceRoot) error {
	for _, n := range next {
		o, ok := find(old, n.Name)
		switch {
		case n.Builtin && (!ok || !o.Builtin):
			return validate.Invalid("service root %s: only a root a fresh install made is builtin", n.Name)
		case ok && o.Builtin && !n.Builtin:
			return validate.Invalid("the builtin service root %s stays builtin", n.Name)
		case ok && o.Builtin && n.Path != o.Path:
			return validate.Invalid("the builtin service root %s stays at %s", n.Name, o.Path)
		}
	}
	for _, o := range old {
		if _, ok := find(next, o.Name); o.Builtin && !ok {
			return validate.Invalid("the builtin service root %s cannot be removed", o.Name)
		}
	}
	return nil
}

func find(roots []ServiceRoot, name string) (ServiceRoot, bool) {
	i := slices.IndexFunc(roots, func(r ServiceRoot) bool { return r.Name == name })
	if i < 0 {
		return ServiceRoot{}, false
	}
	return roots[i], true
}

// String names a root for messages.
func (r ServiceRoot) String() string {
	return fmt.Sprintf("%s (%s, %s, %s)", r.Name, r.Path, r.Pattern, r.Mode)
}

// Catalog is one consistent view of the configured service roots: the
// value every reader of the roots works with (port.RootCatalog answers
// it). It never falls back to a default root of its own.
type Catalog struct{ roots []ServiceRoot }

// NewCatalog is the catalog of roots (copied).
func NewCatalog(roots []ServiceRoot) Catalog { return Catalog{roots: cloneRoots(roots)} }

// Roots lists the roots (a copy).
func (c Catalog) Roots() []ServiceRoot { return cloneRoots(c.roots) }

// Find is the root named name.
func (c Catalog) Find(name string) (ServiceRoot, bool) { return find(c.roots, name) }

// Managed is the managed root named name, or why there is none.
func (c Catalog) Managed(name string) (ServiceRoot, error) {
	r, ok := c.Find(name)
	switch {
	case !ok:
		return r, validate.Invalid("no service root %s (see service discovery config)", name)
	case r.Mode != RootManaged:
		return r, validate.Invalid("service root %s is watched only: services cannot be created in it", name)
	}
	return r, nil
}

// Default is the default root ("" name when the catalog is empty).
func (c Catalog) Default() (ServiceRoot, bool) {
	i := slices.IndexFunc(c.roots, func(r ServiceRoot) bool { return r.Default })
	if i < 0 {
		return ServiceRoot{}, false
	}
	return c.roots[i], true
}

// ServiceDir is the directory of the service name in group of the
// managed root home ("" with no home: a service without a directory).
func (c Catalog) ServiceDir(home, group, name string) (string, error) {
	if home == "" {
		return "", nil
	}
	r, err := c.Managed(home)
	if err != nil {
		return "", err
	}
	return r.Dir(group, name)
}

func cloneRoots(rs []ServiceRoot) []ServiceRoot {
	out := make([]ServiceRoot, len(rs))
	for i, r := range rs {
		r.Ignore = slices.Clone(r.Ignore)
		out[i] = r
	}
	return out
}
