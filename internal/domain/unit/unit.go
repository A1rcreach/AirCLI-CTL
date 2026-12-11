// Package unit translates a service contract into a hardened systemd unit
// text. It is pure and deterministic: the same input renders the same
// bytes. Secrets cannot appear in the output: the contract only carries
// secret:// references, and credentials are loaded by systemd from
// encrypted files.
package unit

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
)

// Options are the facts Render needs beyond the contract.
type Options struct {
	Root            string            // the managed root (/aircreach)
	CredentialPaths map[string]string // credential name → encrypted file (resolved by the secret use case)
	CredExec        string            // absolute path of the __credexec launcher (env:/arg: delivery only)
}

// Render renders the unit of a managed or adopted spec.
func Render(s service.Spec, o Options) ([]byte, error) {
	if len(s.Exec.Argv) == 0 {
		return nil, fmt.Errorf("service %s has no exec", s.Name)
	}
	target := service.TargetDir(o.Root, s)
	work := target
	if s.Exec.WorkingDir != "" && s.Exec.WorkingDir != "." {
		work = path.Join(target, s.Exec.WorkingDir)
	}
	env := map[string]string{"HOME": target, "TMPDIR": target}
	for k, v := range s.Exec.EnvPaths {
		env[k] = path.Join(target, v)
	}
	for k, v := range s.Exec.Env {
		env[k] = v
	}
	argv := append([]string{service.BinaryPath(o.Root, s)}, s.Exec.Argv[1:]...)
	var creds, launch []string
	for _, c := range s.Credentials {
		p, ok := o.CredentialPaths[c.Name]
		if !ok || !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("credential %s of %s is not resolved", c.Name, s.Name)
		}
		creds = append(creds, "LoadCredentialEncrypted="+c.Name+":"+p)
		switch {
		case strings.HasPrefix(c.Deliver, "env:"):
			launch = append(launch, "--env", strings.TrimPrefix(c.Deliver, "env:")+"="+c.Name)
		case strings.HasPrefix(c.Deliver, "arg:"):
			launch = append(launch, "--arg", strings.TrimPrefix(c.Deliver, "arg:")+"="+c.Name)
		}
	}
	if len(launch) > 0 {
		if !strings.HasPrefix(o.CredExec, "/") {
			return nil, fmt.Errorf("service %s needs the credential launcher", s.Name)
		}
		argv = append(append(append([]string{o.CredExec}, launch...), "--"), argv...)
	}
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = Quote(a)
	}
	rw := []string{target}
	for _, p := range s.Unit.ReadWritePaths {
		rw = append(rw, path.Join(target, p))
	}
	desc := s.Description
	if desc == "" {
		desc = "airctl managed service " + s.Name
	}
	nnp := "yes"
	if s.Unit.Hardening == service.HardeningRelaxed {
		nnp = "no"
	}
	restartSec := s.Unit.RestartSec
	if restartSec == 0 {
		restartSec = 3
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	w := func(l string) { b.WriteString(l); b.WriteByte('\n') }
	w("# Managed by airctl. Do not edit; changes are overwritten.")
	w("[Unit]")
	w("Description=" + oneLine(desc))
	w("After=network.target")
	w("")
	w("[Service]")
	w("Type=simple")
	w("User=" + s.Run.User)
	w("Group=" + s.Run.Group)
	w("SupplementaryGroups=")
	for _, k := range keys {
		w("Environment=" + Quote(k+"="+env[k]))
	}
	for _, c := range creds {
		w(c)
	}
	w("WorkingDirectory=" + work)
	w("ExecStart=" + strings.Join(quoted, " "))
	w("Restart=" + s.Unit.Restart)
	w(fmt.Sprintf("RestartSec=%ds", restartSec))
	w("UMask=0007")
	w("NoNewPrivileges=" + nnp)
	w("ProtectSystem=strict")
	w("ProtectHome=yes")
	w("ReadWritePaths=" + strings.Join(rw, " "))
	w("PrivateTmp=yes")
	w("PrivateDevices=yes")
	w("ProtectKernelTunables=yes")
	w("ProtectKernelModules=yes")
	w("ProtectControlGroups=yes")
	w("RestrictSUIDSGID=yes")
	w("LockPersonality=yes")
	w("RestrictNamespaces=yes")
	w("CapabilityBoundingSet=")
	w("")
	w("[Install]")
	w("WantedBy=multi-user.target")
	return []byte(b.String()), nil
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
