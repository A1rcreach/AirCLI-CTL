// Package machine is the host agent's safety floor for machine intents: rules
// that hold whatever the control service renders, so a compromised control service
// can change services only within them and never gains root
// (daemon-spi §7.3). The rules are fixed and know no business model.
package machine

import (
	"fmt"
	"path"
	"slices"
	"strings"
)

// dropInKeys are the only settings a unit drop-in may carry, by section.
var dropInKeys = map[string][]string{
	"Unit": {"Description", "After"},
	"Service": {"Type", "User", "Group", "SupplementaryGroups", "Environment", "LoadCredentialEncrypted",
		"WorkingDirectory", "ExecStart", "Restart", "RestartSec", "UMask", "NoNewPrivileges", "ProtectSystem",
		"ProtectHome", "ReadWritePaths", "PrivateTmp", "PrivateDevices", "ProtectKernelTunables",
		"ProtectKernelModules", "ProtectControlGroups", "RestrictSUIDSGID", "LockPersonality",
		"RestrictNamespaces", "CapabilityBoundingSet"},
}

// hardening are the settings a drop-in must set, and to exactly these
// values; NoNewPrivileges may be no (relaxed hardening) but must be set.
var hardening = map[string]string{
	"ProtectSystem": "strict", "ProtectHome": "yes", "PrivateTmp": "yes", "PrivateDevices": "yes",
	"ProtectKernelTunables": "yes", "ProtectKernelModules": "yes", "ProtectControlGroups": "yes",
	"RestrictSUIDSGID": "yes", "LockPersonality": "yes", "RestrictNamespaces": "yes",
}

// programRoots are the system directories an ExecStart program may live
// in besides the managed root.
var programRoots = []string{"/usr", "/bin"}

// Run is what a drop-in that passed the floor runs: its identity, the
// ExecStart program and whether hardening is relaxed (NoNewPrivileges=no).
type Run struct {
	User, Group string
	Program     string
	Relaxed     bool
}

// Exception reports whether the drop-in runs with an exception: as
// another account than ops, or with relaxed hardening.
func (r Run) Exception(opsUser, opsGroup string) bool {
	return r.User != opsUser || (r.Group != "" && r.Group != opsGroup) || r.Relaxed
}

// CheckDropIn enforces the floor on a unit drop-in: whitelisted settings
// only; a non-root User= and Group= (a privileged service, one the host agent
// configuration lists, may name root for both, and nothing else changes
// for it); the hardening settings present and not weakened; no
// capabilities or supplementary groups; and one ExecStart whose program
// is under root (the managed root) or a system directory.
func CheckDropIn(content, root string, privileged bool) (Run, error) {
	section := ""
	last := map[string]string{}
	seen := map[string]bool{}
	var exec []string
	for i, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasSuffix(line, "\\") {
			return Run{}, fmt.Errorf("line %d: continuation lines are not allowed", i+1)
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			if _, ok := dropInKeys[section]; !ok {
				return Run{}, fmt.Errorf("line %d: section [%s] is not allowed", i+1, section)
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return Run{}, fmt.Errorf("line %d: not a setting", i+1)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !slices.Contains(dropInKeys[section], k) {
			return Run{}, fmt.Errorf("line %d: %s= is not allowed", i+1, k)
		}
		if k == "ExecStart" && v != "" {
			exec = append(exec, v)
		}
		if k == "ExecStart" && v == "" {
			exec = nil
		}
		last[k], seen[k] = v, true
	}
	switch u := last["User"]; {
	case privileged && u == "root":
	case u == "" || u == "root" || strings.TrimLeft(u, "0") == "":
		return Run{}, fmt.Errorf("the User= setting must name a non-root account (root only for a privileged service)")
	}
	switch g := last["Group"]; {
	case privileged && g == "root":
	case g == "root" || (g != "" && strings.TrimLeft(g, "0") == ""):
		return Run{}, fmt.Errorf("the Group= setting must not be root (root only for a privileged service)")
	}
	for k, want := range hardening {
		if last[k] != want {
			return Run{}, fmt.Errorf("%s= must be %s", k, want)
		}
	}
	if nnp := last["NoNewPrivileges"]; nnp != "yes" && nnp != "no" {
		return Run{}, fmt.Errorf("the NoNewPrivileges= setting must be set")
	}
	for _, k := range []string{"CapabilityBoundingSet", "SupplementaryGroups"} {
		if !seen[k] || last[k] != "" {
			return Run{}, fmt.Errorf("%s= must be reset to empty", k)
		}
	}
	if len(exec) != 1 {
		return Run{}, fmt.Errorf("exactly one ExecStart= is required")
	}
	prog, err := program(exec[0])
	if err != nil {
		return Run{}, err
	}
	roots := append([]string{root}, programRoots...)
	if !slices.ContainsFunc(roots, func(r string) bool { return r != "" && within(prog, r) }) {
		return Run{}, fmt.Errorf("the ExecStart= program %s is outside the managed root and system directories", prog)
	}
	return Run{User: last["User"], Group: last["Group"], Program: prog, Relaxed: last["NoNewPrivileges"] == "no"}, nil
}

// program returns the absolute, clean program of an ExecStart value,
// refusing systemd's prefixes (+ ! !! run privileged or skip checks).
func program(v string) (string, error) {
	if strings.ContainsAny(v[:1], "@-:+!") {
		return "", fmt.Errorf("prefixes on ExecStart= are not allowed")
	}
	var p string
	if v[0] == '"' {
		end := strings.IndexByte(v[1:], '"')
		if end < 0 {
			return "", fmt.Errorf("unterminated quote in ExecStart=")
		}
		p = v[1 : end+1]
	} else {
		p, _, _ = strings.Cut(v, " ")
	}
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.ContainsAny(p, "\\$%") {
		return "", fmt.Errorf("the ExecStart= program %q must be a clean absolute path", p)
	}
	return p, nil
}

func within(p, root string) bool { return strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/") }
