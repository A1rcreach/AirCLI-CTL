package service

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// RestoreRemap is the cross-node restore adaptation (mirrors control/domain/node.RestoreRemap
// without importing that package — same fields).
type RestoreRemap struct {
	RunAsUser  string
	RunAsGroup string
	PathFrom   string
	PathTo     string
	PortFrom   int
	PortTo     int
}

func cloneSpec(s Spec) Spec {
	out := s
	out.ListenPorts = slices.Clone(s.ListenPorts)
	out.DependsOn = slices.Clone(s.DependsOn)
	if s.Runtime.Docker != nil {
		d := *s.Runtime.Docker
		d.Command = slices.Clone(d.Command)
		d.Env = maps.Clone(d.Env)
		d.Ports = slices.Clone(d.Ports)
		d.Mounts = slices.Clone(d.Mounts)
		out.Runtime.Docker = &d
	}
	if s.Runtime.Systemd != nil {
		sys := *s.Runtime.Systemd
		sys.Exec.Argv = slices.Clone(sys.Exec.Argv)
		sys.Exec.Env = maps.Clone(sys.Exec.Env)
		sys.Exec.EnvPaths = maps.Clone(sys.Exec.EnvPaths)
		sys.Unit.ReadWritePaths = slices.Clone(sys.Unit.ReadWritePaths)
		sys.Credentials = slices.Clone(sys.Credentials)
		out.Runtime.Systemd = &sys
	}
	if s.Runtime.Kube != nil {
		k := *s.Runtime.Kube
		out.Runtime.Kube = &k
	}
	return out
}

// ApplyRestoreRemaps is a pure transformation returning a deep-copied Spec with
// run identity, bind sources, and published host ports rewritten according to
// remaps. The input Spec is never mutated on either success or failure.
func ApplyRestoreRemaps(s Spec, remaps []RestoreRemap) (Spec, error) {
	if len(remaps) == 0 {
		return Spec{}, fault.User(fault.Invalid, "err.detail.node.restore_requires_remaps", nil, "restore requires remaps (run_as_user and run_as_group)")
	}
	next := cloneSpec(s)
	user, group := "", ""
	for i, r := range remaps {
		if u := strings.TrimSpace(r.RunAsUser); u != "" {
			user = u
		}
		if g := strings.TrimSpace(r.RunAsGroup); g != "" {
			group = g
		}
		if r.PathFrom != "" || r.PathTo != "" {
			if r.PathFrom == "" || r.PathTo == "" {
				return Spec{}, fault.User(fault.Invalid, "err.detail.service.remap_path_pair", map[string]string{"index": fmt.Sprint(i)}, "remap[%d]: path_from and path_to required together", i)
			}
			if err := remapPaths(&next, r.PathFrom, r.PathTo); err != nil {
				return Spec{}, err
			}
		}
		if r.PortFrom != 0 || r.PortTo != 0 {
			if r.PortFrom == 0 || r.PortTo == 0 {
				return Spec{}, fault.User(fault.Invalid, "err.detail.service.remap_port_pair", map[string]string{"index": fmt.Sprint(i)}, "remap[%d]: port_from and port_to required together", i)
			}
			if r.PortTo < 1 || r.PortTo > 65535 {
				return Spec{}, fault.User(fault.Invalid, "err.detail.service.remap_port_range", map[string]string{"index": fmt.Sprint(i)}, "remap[%d]: port_to out of range", i)
			}
			if err := remapPorts(&next, r.PortFrom, r.PortTo); err != nil {
				return Spec{}, err
			}
		}
	}
	if user == "" {
		return Spec{}, fault.User(fault.Invalid, "err.detail.node.restore_requires_run_as_user", nil, "restore requires run_as_user in remaps")
	}
	if group == "" {
		return Spec{}, fault.User(fault.Invalid, "err.detail.node.restore_requires_run_as_group", nil, "restore requires run_as_group in remaps")
	}
	applyRunIdentity(&next, user, group)
	return next, nil
}

func applyRunIdentity(s *Spec, user, group string) {
	if s.Runtime.Systemd != nil {
		s.Runtime.Systemd.Run = RunIdentity{User: user, Group: group}
	}
	if s.Runtime.Docker != nil {
		if group != "" {
			s.Runtime.Docker.User = user + ":" + group
		} else {
			s.Runtime.Docker.User = user
		}
	}
}

func remapPaths(s *Spec, from, to string) error {
	found := false
	if s.Runtime.Docker != nil {
		for i := range s.Runtime.Docker.Mounts {
			m := &s.Runtime.Docker.Mounts[i]
			if m.Type == "bind" && m.Source == from {
				m.Source = to
				found = true
			}
		}
	}
	if s.Runtime.Systemd != nil {
		for i, p := range s.Runtime.Systemd.Unit.ReadWritePaths {
			if p == from {
				s.Runtime.Systemd.Unit.ReadWritePaths[i] = to
				found = true
			}
		}
		if s.Runtime.Systemd.Exec.WorkingDir == from {
			s.Runtime.Systemd.Exec.WorkingDir = to
			found = true
		}
	}
	if !found {
		return fault.User(fault.Invalid, "err.detail.service.remap_path_missing", map[string]string{"path": from}, "path %q not found on service for remapping", from)
	}
	return nil
}

func remapPorts(s *Spec, from, to int) error {
	found := false
	for i, p := range s.ListenPorts {
		if p == from {
			s.ListenPorts[i] = to
			found = true
		}
	}
	if s.Runtime.Docker != nil {
		for i := range s.Runtime.Docker.Ports {
			if s.Runtime.Docker.Ports[i].Host == from {
				s.Runtime.Docker.Ports[i].Host = to
				found = true
			}
		}
	}
	if !found {
		return fault.User(fault.Invalid, "err.detail.service.remap_port_missing", map[string]string{"port": fmt.Sprint(from)}, "port %d not found on service for remapping", from)
	}
	return nil
}

// RemapPortConflict reports whether hostPort is already published by another
// service's docker ports or listen_ports.
func RemapPortConflict(others []Spec, selfName string, hostPort int) error {
	for _, o := range others {
		if o.Name == selfName {
			continue
		}
		for _, p := range o.ListenPorts {
			if p == hostPort {
				return fault.User(fault.Conflict, "err.detail.service.remap_port_listen", map[string]string{"port": fmt.Sprint(hostPort), "service": o.Name}, "port %d already used by service %s listen_ports", hostPort, o.Name)
			}
		}
		if o.Runtime.Docker != nil {
			for _, dp := range o.Runtime.Docker.Ports {
				if dp.Host == hostPort {
					return fault.User(fault.Conflict, "err.detail.service.remap_port_published", map[string]string{"port": fmt.Sprint(hostPort), "service": o.Name}, "port %d already published by service %s", hostPort, o.Name)
				}
			}
		}
	}
	return nil
}

// RemapPathConflict reports whether path is already a bind source of another service.
func RemapPathConflict(others []Spec, selfName, path string) error {
	for _, o := range others {
		if o.Name == selfName {
			continue
		}
		if o.Runtime.Docker == nil {
			continue
		}
		for _, m := range o.Runtime.Docker.Mounts {
			if m.Type == "bind" && m.Source == path {
				return fault.User(fault.Conflict, "err.detail.service.remap_path_bound", map[string]string{"path": path, "service": o.Name}, "path %q already bound by service %s", path, o.Name)
			}
		}
	}
	return nil
}
