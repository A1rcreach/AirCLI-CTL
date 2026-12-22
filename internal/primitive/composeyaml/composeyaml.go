// Package composeyaml parses Docker Compose YAML using strict yaml.Node
// traversal and enforces AirCLI-CTL's host security floor before any Compose
// file is written or applied on a managed node.
package composeyaml

import (
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"gopkg.in/yaml.v3"
)

var forbiddenCaps = []string{
	"ALL",
	"SYS_ADMIN",
	"SYS_PTRACE",
	"SYS_MODULE",
	"NET_ADMIN",
	"DAC_OVERRIDE",
}

var forbiddenBindPrefixes = []string{
	"/etc",
	"/root",
	"/boot",
	"/dev",
	"/proc",
	"/sys",
	"/run",
	"/var/run",
	"/usr",
	"/bin",
	"/sbin",
	"/lib",
	"/lib64",
}

// IsForbiddenHostPath reports whether p targets a sensitive OS root,
// runtime socket directory, or AirCreach's own .airctl tree.
func IsForbiddenHostPath(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") {
		return false
	}
	clean := path.Clean(p)
	if !filepath.IsAbs(clean) {
		return true
	}
	if clean == "/" {
		return true
	}
	if strings.Contains(clean, "/.airctl/") || strings.HasSuffix(clean, "/.airctl") {
		return true
	}
	for _, sys := range forbiddenBindPrefixes {
		if clean == sys || strings.HasPrefix(clean, sys+"/") {
			return true
		}
	}
	return false
}

// Validate parses raw Compose YAML into a yaml.Node AST, rejects aliases and
// duplicate keys, and enforces the host security floor on every service.
func Validate(raw string) error {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return fault.User(fault.Invalid, "err.detail.docker.invalid_compose_yaml", nil, "invalid compose yaml: %v", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return fault.User(fault.Invalid, "err.detail.docker.compose_yaml_must_be_a_mapping", nil, "compose yaml must be a mapping")
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fault.User(fault.Invalid, "err.detail.docker.compose_yaml_root_mapping", nil, "compose yaml root must be a mapping")
	}
	if err := checkNoAliasesOrDups(root); err != nil {
		return err
	}
	services := mappingValue(root, "services")
	if services == nil || services.Kind != yaml.MappingNode || len(services.Content) == 0 {
		return fault.User(fault.Invalid, "err.detail.docker.compose_yaml_define_least_one_service", nil, "compose yaml must define at least one service")
	}
	for i := 0; i < len(services.Content); i += 2 {
		name := services.Content[i].Value
		svc := services.Content[i+1]
		if svc.Kind != yaml.MappingNode {
			return fault.User(fault.Invalid, "err.detail.docker.compose_service_must_be_a_mapping", map[string]string{"service": fmt.Sprint(name)}, "compose service %s: must be a mapping", name)
		}
		if err := validateServiceNode(name, svc); err != nil {
			return err
		}
	}
	return nil
}

func checkNoAliasesOrDups(n *yaml.Node) error {
	if n == nil {
		return nil
	}
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return fault.User(fault.SafetyCheck, "err.detail.docker.compose_yaml_anchors_aliases_forbidden", nil, "compose yaml anchors and aliases are forbidden")
	}
	if n.Kind == yaml.MappingNode {
		seen := make(map[string]struct{}, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			if _, ok := seen[k]; ok {
				return fault.User(fault.Invalid, "err.detail.docker.duplicate_yaml_key", map[string]string{"key": fmt.Sprint(k)}, "duplicate yaml key %q", k)
			}
			seen[k] = struct{}{}
			if err := checkNoAliasesOrDups(n.Content[i+1]); err != nil {
				return err
			}
		}
		return nil
	}
	for _, c := range n.Content {
		if err := checkNoAliasesOrDups(c); err != nil {
			return err
		}
	}
	return nil
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func validateServiceNode(name string, svc *yaml.Node) error {
	if v := mappingValue(svc, "privileged"); v != nil && strings.EqualFold(strings.TrimSpace(v.Value), "true") {
		return fault.User(fault.SafetyCheck, "err.detail.docker.compose_service_privileged_mode_forbidden", map[string]string{"service": fmt.Sprint(name)}, "compose service %s: privileged mode is forbidden", name)
	}
	for _, ns := range []string{"network_mode", "pid", "ipc", "uts"} {
		if v := mappingValue(svc, ns); v != nil && strings.EqualFold(strings.TrimSpace(v.Value), "host") {
			return fault.User(fault.SafetyCheck, "err.detail.docker.compose_service_host_namespace_sharing_i", map[string]string{"service": fmt.Sprint(name), "value": fmt.Sprint(ns)}, "compose service %s: host namespace sharing (%s) is forbidden", name, ns)
		}
	}
	if caps := mappingValue(svc, "cap_add"); caps != nil && caps.Kind == yaml.SequenceNode {
		for _, item := range caps.Content {
			c := strings.ToUpper(strings.TrimSpace(item.Value))
			if slices.Contains(forbiddenCaps, c) {
				return fault.User(fault.SafetyCheck, "err.detail.docker.compose_service_capability_is_forbidden", map[string]string{"service": fmt.Sprint(name), "capability": fmt.Sprint(item.Value)}, "compose service %s: capability %s is forbidden", name, item.Value)
			}
		}
	}
	if devs := mappingValue(svc, "devices"); devs != nil && len(devs.Content) > 0 {
		return fault.User(fault.SafetyCheck, "err.detail.docker.compose_service_host_device_passthrough", map[string]string{"service": fmt.Sprint(name)}, "compose service %s: host device passthrough is forbidden", name)
	}
	if sec := mappingValue(svc, "security_opt"); sec != nil && sec.Kind == yaml.SequenceNode {
		for _, item := range sec.Content {
			low := strings.ToLower(strings.TrimSpace(item.Value))
			if strings.Contains(low, "unconfined") || strings.Contains(low, "label:disable") || strings.Contains(low, "label=disable") {
				return fault.User(fault.SafetyCheck, "err.detail.docker.compose_service_security_opt_is_forbidden", map[string]string{"service": fmt.Sprint(name), "security_opt": fmt.Sprint(item.Value)}, "compose service %s: security_opt %q is forbidden", name, item.Value)
			}
		}
	}
	if vols := mappingValue(svc, "volumes"); vols != nil && vols.Kind == yaml.SequenceNode {
		for _, item := range vols.Content {
			src := volumeNodeSource(item)
			if IsForbiddenHostPath(src) {
				return fault.User(fault.SafetyCheck, "err.detail.docker.compose_service_host_bind_mount_forbidden", map[string]string{"service": fmt.Sprint(name), "mount": fmt.Sprint(src)}, "compose service %s: host bind mount %q is forbidden", name, src)
			}
		}
	}
	return nil
}

func volumeNodeSource(n *yaml.Node) string {
	switch n.Kind {
	case yaml.ScalarNode:
		src, _, _ := strings.Cut(n.Value, ":")
		return strings.TrimSpace(src)
	case yaml.MappingNode:
		if v := mappingValue(n, "source"); v != nil {
			return strings.TrimSpace(v.Value)
		}
	}
	return ""
}
