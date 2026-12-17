// Package unit translates a service contract into the systemd settings
// airctl overrides for it. It is the only source of those settings and is
// pure and deterministic: the same input yields the same fields in the
// same order. It says nothing about files: host/systemd renders
// the fields as a drop-in (<unit>.d/50-airctl.conf) and leaves the vendor
// unit alone. Secrets cannot appear in the output: the contract only
// carries secret:// references, and credentials are loaded by systemd from
// encrypted files.
package unit

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
)

// Options are the facts Overrides needs beyond the contract.
type Options struct {
	Dir             string            // the service directory (service.Roots.Dir)
	CredentialPaths map[string]string // credential name → encrypted file (resolved by the secret use case)
	CredExec        string            // absolute path of the __credexec launcher (env:/arg: delivery only)
}

// Field is one overridden setting. Values are assigned in order; Reset
// first clears what the vendor unit (or an earlier file) assigned, as
// systemd requires for list settings such as ExecStart= and Environment=
// (an empty assignment empties the list). A Reset field without values is
// just the empty assignment (SupplementaryGroups=, CapabilityBoundingSet=).
type Field struct {
	Section string // Unit or Service
	Key     string
	Values  []string
	Reset   bool
}

func one(section, key, v string) Field { return Field{Section: section, Key: key, Values: []string{v}} }

func list(section, key string, v ...string) Field {
	return Field{Section: section, Key: key, Values: v, Reset: true}
}

// Overrides returns the settings airctl sets for a managed or adopted
// spec. Values are already in systemd syntax (quoted where needed).
func Overrides(s service.Spec, o Options) ([]Field, error) {
	if len(s.Runtime.Systemd.Exec.Argv) == 0 {
		return nil, fmt.Errorf("service %s has no exec", s.Name)
	}
	target := o.Dir
	if !strings.HasPrefix(target, "/") {
		return nil, fmt.Errorf("service %s has no service directory", s.Name)
	}
	work := target
	if s.Runtime.Systemd.Exec.WorkingDir != "" && s.Runtime.Systemd.Exec.WorkingDir != "." {
		work = path.Join(target, s.Runtime.Systemd.Exec.WorkingDir)
	}
	env := map[string]string{"HOME": target, "TMPDIR": target}
	for k, v := range s.Runtime.Systemd.Exec.EnvPaths {
		env[k] = path.Join(target, v)
	}
	for k, v := range s.Runtime.Systemd.Exec.Env {
		env[k] = v
	}
	var creds []string
	launcher := false
	for _, c := range s.Runtime.Systemd.Credentials {
		p, ok := o.CredentialPaths[c.Name]
		if !ok || !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("credential %s of %s is not resolved", c.Name, s.Name)
		}
		creds = append(creds, c.Name+":"+p)
		launcher = launcher || c.Deliver != "file"
	}
	if launcher && !strings.HasPrefix(o.CredExec, "/") {
		return nil, fmt.Errorf("service %s needs the credential launcher", s.Name)
	}
	argv := service.LaunchArgv(target, o.CredExec, s)
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = Quote(a)
	}
	rw := []string{target}
	for _, p := range s.Runtime.Systemd.Unit.ReadWritePaths {
		rw = append(rw, path.Join(target, p))
	}
	desc := s.Description
	if desc == "" {
		desc = "airctl managed service " + s.Name
	}
	nnp := "yes"
	if s.Runtime.Systemd.Unit.Hardening == service.HardeningRelaxed {
		nnp = "no"
	}
	restartSec := s.Runtime.Systemd.Unit.RestartSec
	if restartSec == 0 {
		restartSec = 3
	}
	var envs []string
	for _, k := range slices.Sorted(maps.Keys(env)) {
		envs = append(envs, Quote(k+"="+env[k]))
	}
	return []Field{
		one("Unit", "Description", oneLine(desc)),
		one("Unit", "After", "network.target"),
		one("Service", "Type", "simple"),
		one("Service", "User", s.Runtime.Systemd.Run.User),
		one("Service", "Group", s.Runtime.Systemd.Run.Group),
		list("Service", "SupplementaryGroups"),
		list("Service", "Environment", envs...),
		list("Service", "LoadCredentialEncrypted", creds...),
		one("Service", "WorkingDirectory", work),
		list("Service", "ExecStart", strings.Join(quoted, " ")),
		one("Service", "Restart", s.Runtime.Systemd.Unit.Restart),
		one("Service", "RestartSec", fmt.Sprintf("%ds", restartSec)),
		one("Service", "UMask", "0007"),
		one("Service", "NoNewPrivileges", nnp),
		one("Service", "ProtectSystem", "strict"),
		one("Service", "ProtectHome", "yes"),
		list("Service", "ReadWritePaths", strings.Join(rw, " ")),
		one("Service", "PrivateTmp", "yes"),
		one("Service", "PrivateDevices", "yes"),
		one("Service", "ProtectKernelTunables", "yes"),
		one("Service", "ProtectKernelModules", "yes"),
		one("Service", "ProtectControlGroups", "yes"),
		one("Service", "RestrictSUIDSGID", "yes"),
		one("Service", "LockPersonality", "yes"),
		one("Service", "RestrictNamespaces", "yes"),
		list("Service", "CapabilityBoundingSet"),
	}, nil
}

func oneLine(s string) string { return strings.NewReplacer("\n", " ", "\r", " ").Replace(s) }

// Quote quotes one argument for systemd ExecStart/Environment syntax.
func Quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '%':
			b.WriteString("%%")
		case '$':
			b.WriteString("$$")
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
