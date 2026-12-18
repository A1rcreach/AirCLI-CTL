// Package composeyaml parses Docker Compose YAML and enforces
// AirCLI-CTL's host security floor before any Compose file is written or
// applied on a managed node.
package composeyaml

import (
	"path"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"gopkg.in/yaml.v3"
)

type composeDoc struct {
	Services map[string]serviceSpec `yaml:"services"`
}

type serviceSpec struct {
	Privileged  bool     `yaml:"privileged"`
	NetworkMode string   `yaml:"network_mode"`
	PID         string   `yaml:"pid"`
	IPC         string   `yaml:"ipc"`
	UTS         string   `yaml:"uts"`
	CapAdd      []string `yaml:"cap_add"`
	Volumes     []any    `yaml:"volumes"`
}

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
	"/boot",
	"/proc",
	"/sys",
	"/dev",
	"/var/run/docker.sock",
	"/run/docker.sock",
	"/run/airctl",
	"/root/.ssh",
}

// Validate parses raw Compose YAML and rejects configurations that violate
// the host security floor.
func Validate(raw string) error {
	var doc composeDoc
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return fault.New(fault.Invalid, "invalid compose yaml: %v", err)
	}
	if len(doc.Services) == 0 {
		return fault.New(fault.Invalid, "compose yaml must define at least one service")
	}
	for name, svc := range doc.Services {
		if svc.Privileged {
			return fault.New(fault.SafetyCheck, "compose service %s: privileged mode is forbidden", name)
		}
		if strings.EqualFold(svc.NetworkMode, "host") || strings.EqualFold(svc.PID, "host") ||
			strings.EqualFold(svc.IPC, "host") || strings.EqualFold(svc.UTS, "host") {
			return fault.New(fault.SafetyCheck, "compose service %s: host namespace sharing is forbidden", name)
		}
		for _, capName := range svc.CapAdd {
			if slices.Contains(forbiddenCaps, strings.ToUpper(strings.TrimSpace(capName))) {
				return fault.New(fault.SafetyCheck, "compose service %s: capability %s is forbidden", name, capName)
			}
		}
		for _, v := range svc.Volumes {
			src := volumeSource(v)
			if isForbiddenBind(src) {
				return fault.New(fault.SafetyCheck, "compose service %s: host bind mount %q is forbidden", name, src)
			}
		}
	}
	return nil
}

func volumeSource(v any) string {
	switch x := v.(type) {
	case string:
		src, _, _ := strings.Cut(x, ":")
		return strings.TrimSpace(src)
	case map[string]any:
		if s, ok := x["source"].(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func isForbiddenBind(src string) bool {
	if src == "" || !strings.HasPrefix(src, "/") {
		return false
	}
	clean := path.Clean(src)
	if clean == "/" || strings.Contains(clean, ".airctl") {
		return true
	}
	for _, prefix := range forbiddenBindPrefixes {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return true
		}
	}
	return false
}
