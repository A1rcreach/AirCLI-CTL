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

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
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
	var exec, creds, rwPaths, envs []string
	for i, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasSuffix(line, "\\") {
			return Run{}, fault.User(fault.SafetyCheck, "err.detail.host.dropin_continuation", map[string]string{"line": fmt.Sprint(i + 1)}, "line %d: continuation lines are not allowed", i+1)
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			if _, ok := dropInKeys[section]; !ok {
				return Run{}, fault.User(fault.SafetyCheck, "err.detail.host.dropin_section", map[string]string{"line": fmt.Sprint(i + 1), "section": section}, "line %d: section [%s] is not allowed", i+1, section)
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return Run{}, fault.User(fault.SafetyCheck, "err.detail.host.dropin_not_setting", map[string]string{"line": fmt.Sprint(i + 1)}, "line %d: not a setting", i+1)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !slices.Contains(dropInKeys[section], k) {
			return Run{}, fault.User(fault.SafetyCheck, "err.detail.host.dropin_key", map[string]string{"line": fmt.Sprint(i + 1), "key": k}, "line %d: %s= is not allowed", i+1, k)
		}
		switch k {
		case "ExecStart":
			if v != "" {
				exec = append(exec, v)
			} else {
				exec = nil
			}
		case "LoadCredentialEncrypted":
			if v != "" {
				creds = append(creds, v)
			} else {
				creds = nil
			}
		case "ReadWritePaths":
			if v != "" {
				rwPaths = append(rwPaths, v)
			} else {
				rwPaths = nil
			}
		case "Environment":
			if v != "" {
				envs = append(envs, v)
			} else {
				envs = nil
			}
		}
		last[k], seen[k] = v, true
	}
	switch u := last["User"]; {
	case privileged && u == "root":
	case u == "" || u == "root" || strings.TrimLeft(u, "0") == "":
		return Run{}, fault.User(fault.SafetyCheck, "err.detail.host.dropin_user", nil, "the User= setting must name a non-root account (root only for a privileged service)")
	}
	switch g := last["Group"]; {
	case privileged && g == "root":
	case g == "root" || (g != "" && strings.TrimLeft(g, "0") == ""):
		return Run{}, fault.User(fault.SafetyCheck, "err.detail.host.dropin_group", nil, "the Group= setting must not be root (root only for a privileged service)")
	}
	for k, want := range hardening {
		if last[k] != want {
			return Run{}, fault.User(fault.SafetyCheck, "err.detail.host.dropin_hardening", map[string]string{"key": k, "want": want}, "%s= must be %s", k, want)
		}
	}
	if nnp := last["NoNewPrivileges"]; nnp != "yes" && nnp != "no" {
		return Run{}, fault.User(fault.SafetyCheck, "err.detail.host.dropin_nnp", nil, "the NoNewPrivileges= setting must be set")
	}
	for _, k := range []string{"CapabilityBoundingSet", "SupplementaryGroups"} {
		if !seen[k] || last[k] != "" {
			return Run{}, fault.User(fault.SafetyCheck, "err.detail.host.dropin_reset", map[string]string{"key": k}, "%s= must be reset to empty", k)
		}
	}
	if len(exec) != 1 {
		return Run{}, fault.User(fault.SafetyCheck, "err.detail.host.dropin_execstart", nil, "exactly one ExecStart= is required")
	}
	if err := checkDropInValues(creds, rwPaths, envs, root); err != nil {
		return Run{}, err
	}
	prog, err := program(exec[0])
	if err != nil {
		return Run{}, err
	}
	airctlDir := layout.Layout{Root: root}.Airctl()
	roots := append([]string{root}, programRoots...)
	if (root != "" && within(prog, airctlDir)) || !slices.ContainsFunc(roots, func(r string) bool { return r != "" && within(prog, r) }) {
		return Run{}, fault.User(fault.SafetyCheck, "err.detail.host.dropin_program_outside", map[string]string{"program": prog}, "the ExecStart= program %s is outside the managed root and system directories", prog)
	}
	return Run{User: last["User"], Group: last["Group"], Program: prog, Relaxed: last["NoNewPrivileges"] == "no"}, nil
}

// dangerousEnvKeys are loader/shell variables that can hijack execution
// inside a service unit even when the binary itself is sealed.
var dangerousEnvKeys = map[string]bool{
	"LD_PRELOAD": true, "LD_LIBRARY_PATH": true, "LD_AUDIT": true,
	"GCONV_PATH": true, "HOSTALIASES": true, "IFS": true,
	"BASH_ENV": true, "ENV": true,
}

// checkDropInValues enforces value-level safety bounds on whitelisted
// directives (credential paths, writable paths, environment keys).
func checkDropInValues(creds, rwPaths, envs []string, root string) error {
	secretsRoot := layout.Layout{Root: root}.ServiceSecrets()
	for _, cred := range creds {
		name, credPath, ok := strings.Cut(cred, ":")
		if !ok || name == "" || !strings.HasPrefix(credPath, "/") || path.Clean(credPath) != credPath {
			return fault.User(fault.SafetyCheck, "err.detail.host.dropin_cred", nil, "setting LoadCredentialEncrypted= must be <name>:<clean-abs-path>")
		}
		if root == "" || !within(credPath, secretsRoot) {
			return fault.User(fault.SafetyCheck, "err.detail.host.dropin_cred_path", map[string]string{"path": credPath, "root": secretsRoot}, "setting LoadCredentialEncrypted= path %s must be under %s", credPath, secretsRoot)
		}
	}
	airctlDir := layout.Layout{Root: root}.Airctl()
	for _, rw := range rwPaths {
		for _, p := range strings.Fields(rw) {
			if !strings.HasPrefix(p, "/") || path.Clean(p) != p {
				return fault.User(fault.SafetyCheck, "err.detail.host.dropin_rw_path", map[string]string{"path": p}, "setting ReadWritePaths= entry %q must be a clean absolute path", p)
			}
			if root == "" || !within(p, root) || within(p, airctlDir) || p == airctlDir {
				return fault.User(fault.SafetyCheck, "err.detail.host.dropin_rw_outside", map[string]string{"path": p}, "setting ReadWritePaths= entry %q is outside the managed root", p)
			}
		}
	}
	for _, env := range envs {
		for _, tok := range splitQuotedFields(env) {
			k, _, ok := strings.Cut(tok, "=")
			if ok && dangerousEnvKeys[strings.ToUpper(strings.TrimSpace(k))] {
				return fault.User(fault.SafetyCheck, "err.detail.host.dropin_env", map[string]string{"key": k}, "setting Environment= key %q is not allowed", k)
			}
		}
	}
	return nil
}

func splitQuotedFields(s string) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && (c == ' ' || c == '\t') {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(c)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// program returns the absolute, clean program of an ExecStart value,
// refusing systemd's prefixes (+ ! !! | run privileged or skip checks).
func program(v string) (string, error) {
	if strings.ContainsAny(v[:1], "@-:+!|") {
		return "", fault.User(fault.SafetyCheck, "err.detail.host.dropin_exec_prefix", nil, "prefixes on ExecStart= are not allowed")
	}
	var p string
	if v[0] == '"' {
		end := strings.IndexByte(v[1:], '"')
		if end < 0 {
			return "", fault.User(fault.SafetyCheck, "err.detail.host.dropin_exec_quote", nil, "unterminated quote in ExecStart=")
		}
		p = v[1 : end+1]
	} else {
		if i := strings.IndexAny(v, " \t"); i >= 0 {
			p = v[:i]
		} else {
			p = v
		}
	}
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || strings.ContainsAny(p, "\\$%") {
		return "", fault.User(fault.SafetyCheck, "err.detail.host.dropin_exec_path", map[string]string{"program": p}, "the ExecStart= program %q must be a clean absolute path", p)
	}
	return p, nil
}

func within(p, root string) bool { return strings.HasPrefix(p, strings.TrimSuffix(root, "/")+"/") }
