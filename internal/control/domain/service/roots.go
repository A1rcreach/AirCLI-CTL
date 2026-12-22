package service

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Root is a service root as the host agent reports it (state.host): the
// control service never decides the roots, it reads them. A managed
// root holds service directories at <Path>/[<group>/]<name>.
type Root struct {
	Name           string
	Path           string
	Pattern        string
	Managed        bool
	MonitorDefault bool
	Default        bool
}

// Roots are the host agent's service roots: the one source the control
// service places a service directory and picks a default home from.
type Roots []Root

// Find is the root named name.
func (rs Roots) Find(name string) (Root, bool) {
	i := slices.IndexFunc(rs, func(r Root) bool { return r.Name == name })
	if i < 0 {
		return Root{}, false
	}
	return rs[i], true
}

// DefaultHome is the name of the default root ("" when the host agent
// reports none).
func (rs Roots) DefaultHome() string {
	i := slices.IndexFunc(rs, func(r Root) bool { return r.Default })
	if i < 0 {
		return ""
	}
	return rs[i].Name
}

// Place checks that home and group place a service: home is a managed
// root and group has exactly the root's group levels.
func (rs Roots) Place(home, group string) (Root, error) {
	r, ok := rs.Find(home)
	switch {
	case !ok:
		return r, fault.User(fault.Invalid, "err.detail.service.service_root_service_discovery_config_lists", map[string]string{"root": fmt.Sprint(home)}, "no service root %s (service discovery config lists the roots)", home)
	case !r.Managed:
		return r, fault.User(fault.Invalid, "err.detail.service.service_root_watch_root_service_lives", map[string]string{"root": fmt.Sprint(home)}, "service root %s is a watch root: a service lives in a managed root", home)
	}
	if group != "" {
		if err := validate.ServiceGroup(group); err != nil {
			return r, err
		}
	}
	if want := strings.Count(r.Pattern, "{group}"); validate.GroupDepth(group) != want {
		return r, fault.User(fault.Invalid, "err.detail.service.service_root_service_there_names_group", map[string]string{"root": fmt.Sprint(home), "pattern": fmt.Sprint(r.Pattern), "names": fmt.Sprint(want), "group": fmt.Sprint(group)}, "service root %s is %s: a service there names %d group level(s), not %q", home, r.Pattern, want, group)
	}
	return r, nil
}

// MonitorDefault is whether a service placed by home and group is
// monitored when its contract does not say: its root's monitor_default
// (a service without a directory is: an admin bound it on purpose).
func (rs Roots) MonitorDefault(home, group string) (bool, error) {
	if home == "" {
		return true, nil
	}
	r, err := rs.Place(home, group)
	return r.MonitorDefault, err
}

// Dir is the service directory of s: its root's path, its group, its
// name ("" for a service without a directory). The host agent's roots
// place it the same (layout.ServiceRoot.Dir) and refuse a registration
// they place elsewhere.
func (rs Roots) Dir(s Spec) (string, error) {
	if s.Home == "" {
		return "", nil
	}
	r, err := rs.Place(s.Home, s.Group)
	if err != nil {
		return "", err
	}
	return path.Join(r.Path, s.Group, s.Name), nil
}

// Defaults are what normalizing a contract fills from the host: the
// identity a service runs as unless granted another, and the home of a
// service with a directory whose contract names none (the default
// root's).
type Defaults struct {
	Ops  Identity
	Home string
}
