package service

import (
	"fmt"
	"strings"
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

// ApplyRestoreRemaps rewrites s in place: run identity, bind sources, and published
// host ports according to remaps. Missing required identity fields are refused.
func ApplyRestoreRemaps(s *Spec, remaps []RestoreRemap) error {
	if s == nil {
		return fmt.Errorf("spec required")
	}
	if len(remaps) == 0 {
		return fmt.Errorf("restore requires remaps (run_as_user and run_as_group)")
	}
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
				return fmt.Errorf("remap[%d]: path_from and path_to required together", i)
			}
			if err := remapPaths(s, r.PathFrom, r.PathTo); err != nil {
				return fmt.Errorf("remap[%d]: %w", i, err)
			}
		}
		if r.PortFrom != 0 || r.PortTo != 0 {
			if r.PortFrom == 0 || r.PortTo == 0 {
				return fmt.Errorf("remap[%d]: port_from and port_to required together", i)
			}
			if r.PortTo < 1 || r.PortTo > 65535 {
				return fmt.Errorf("remap[%d]: port_to out of range", i)
			}
			if err := remapPorts(s, r.PortFrom, r.PortTo); err != nil {
				return fmt.Errorf("remap[%d]: %w", i, err)
			}
		}
	}
	if user == "" {
		return fmt.Errorf("restore requires run_as_user in remaps")
	}
	if group == "" {
		return fmt.Errorf("restore requires run_as_group in remaps")
	}
	applyRunIdentity(s, user, group)
	return nil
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
		return fmt.Errorf("path %q not found on service for remapping", from)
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
		return fmt.Errorf("port %d not found on service for remapping", from)
	}
	return nil
}

// RemapPortConflict reports whether hostPort is already published by another
// service's docker ports or listen_ports.
func RemapPortConflict(others []Spec, selfName string, hostPort int) string {
	for _, o := range others {
		if o.Name == selfName {
			continue
		}
		for _, p := range o.ListenPorts {
			if p == hostPort {
				return fmt.Sprintf("port %d already used by service %s listen_ports", hostPort, o.Name)
			}
		}
		if o.Runtime.Docker != nil {
			for _, dp := range o.Runtime.Docker.Ports {
				if dp.Host == hostPort {
					return fmt.Sprintf("port %d already published by service %s", hostPort, o.Name)
				}
			}
		}
	}
	return ""
}

// RemapPathConflict reports whether path is already a bind source of another service.
func RemapPathConflict(others []Spec, selfName, path string) string {
	for _, o := range others {
		if o.Name == selfName {
			continue
		}
		if o.Runtime.Docker == nil {
			continue
		}
		for _, m := range o.Runtime.Docker.Mounts {
			if m.Type == "bind" && m.Source == path {
				return fmt.Sprintf("path %q already bound by service %s", path, o.Name)
			}
		}
	}
	return ""
}
