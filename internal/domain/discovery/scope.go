package discovery

import (
	"fmt"
	"path"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

// Scope bounds what one scan looks at. The zero scope is the managed
// roots (the ones services are created in); All is every configured
// root and every runtime (the periodic scan: the only one whose absences
// count). Roots names roots (any mode), Runtimes the runtimes whose
// objects are listed (none = all), Path keeps the roots and entries on
// one directory's line (an entry under it, or a root it lies in).
type Scope struct {
	All      bool
	Roots    []string
	Runtimes []string
	Path     string
}

// Everything is the scope of the periodic scan.
func Everything() Scope { return Scope{All: true} }

// Check validates s against the configured roots.
func (s Scope) Check(roots []layout.ServiceRoot) error {
	if s.All && (len(s.Roots) > 0 || len(s.Runtimes) > 0 || s.Path != "") {
		return fault.User(fault.Invalid, "err.detail.service.discovery_scan_everything_takes_roots_runtimes", nil, "discovery: a scan of everything takes no roots, runtimes or path")
	}
	for _, n := range s.Roots {
		if !slices.ContainsFunc(roots, func(r layout.ServiceRoot) bool { return r.Name == n }) {
			return fault.User(fault.Invalid, "err.detail.service.discovery_no_service_root", map[string]string{"root": fmt.Sprint(n)}, "discovery: no service root %q", n)
		}
	}
	for _, k := range s.Runtimes {
		if !runtimes.Known(k) {
			return fault.User(fault.Invalid, "err.detail.service.discovery_no_runtime", map[string]string{"runtime": fmt.Sprint(k)}, "discovery: no runtime %q", k)
		}
	}
	if s.Path != "" && (!path.IsAbs(s.Path) || path.Clean(s.Path) != s.Path) {
		return fault.User(fault.Invalid, "err.detail.service.discovery_scope_path_clean_absolute_path", map[string]string{"path": fmt.Sprint(s.Path)}, "discovery: scope path %q is not a clean absolute path", s.Path)
	}
	return nil
}

// Root is whether s covers root r.
func (s Scope) Root(r layout.ServiceRoot) bool {
	switch {
	case s.All:
		return true
	case len(s.Roots) > 0:
		if !slices.Contains(s.Roots, r.Name) {
			return false
		}
	case r.Mode != layout.RootManaged:
		return false
	}
	return s.Path == "" || within(s.Path, r.Path) || within(r.Path, s.Path)
}

// Covers is whether s covers the path p (an entry, a declared path).
func (s Scope) Covers(p string) bool {
	return s.All || s.Path == "" || within(s.Path, p) || within(p, s.Path)
}

// Runtime is whether s lists the objects of runtime kind.
func (s Scope) Runtime(kind string) bool {
	return s.All || len(s.Runtimes) == 0 || slices.Contains(s.Runtimes, kind)
}

// within is whether p is dir or lies under it.
func within(dir, p string) bool {
	return p == dir || dir == "/" || len(p) > len(dir) && p[:len(dir)] == dir && p[len(dir)] == '/'
}
