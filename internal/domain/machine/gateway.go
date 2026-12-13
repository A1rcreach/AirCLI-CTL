package machine

import (
	"fmt"
	"path"
	"slices"
	"strings"
)

// BaseMarker opens every base unit airctl writes: a unit file is airctl's
// (and removable) only when it starts with it.
const BaseMarker = "# airctl base unit"

// BaseUnit is the minimal base unit of a unit without a fragment of its
// own: systemd does not load a unit that has drop-ins only (verified on
// the harness, systemd 257: LoadState=not-found), so the base gives it a
// fragment; every setting still lives in the drop-in (dropIn: its file
// name in <unit>.d/). [Install] is here because systemctl enable reads it
// from the fragment.
func BaseUnit(unit, dropIn string) []byte {
	return []byte(BaseMarker + "; settings live in " + unit + ".d/" + dropIn + ". Do not edit.\n" +
		"[Unit]\nDescription=airctl managed service " + unit + "\n\n[Install]\nWantedBy=multi-user.target\n")
}

// IsBaseUnit reports whether a unit file is an airctl base unit.
func IsBaseUnit(text []byte) bool { return strings.HasPrefix(string(text), BaseMarker) }

// Gateway is the gateway as the daemon runs it: a fixed component of the
// daemon, not a registered service. Every field comes from the daemon's
// root-owned configuration (gateway.*); the CTL service never names any
// of them. Its trust is that configuration plus CheckTrustedProgram, not
// the sealed program chain of the registered services.
type Gateway struct {
	Unit    string   // gateway.unit
	Program string   // gateway.program, the base unit's ExecStart
	Args    []string // gateway.args, its arguments
	Config  string   // gateway.config, the file it starts from
	// RuntimeDir is gateway.runtime_dir: the directory under /run the
	// base unit makes (RuntimeDirectory=, 0750) and systemd removes when
	// the gateway stops; its management socket and the placement root
	// live there.
	RuntimeDir string
	User       string // gateway.user, the account it runs as
	// Group is gateway.group: the group the drop-in runs it with
	// (Group=); its members (the CTL service's account) reach the
	// management socket, nothing else of the gateway's.
	Group string
}

// StateDir is the gateway's state directory under /var/lib (certificates,
// the program's own data).
func (g Gateway) StateDir() string { return strings.TrimSuffix(g.Unit, ".service") }

// Base is the gateway's base unit: the program, the account and the
// directories, all from the daemon's configuration; the hardening lives
// in the drop-in (CheckGatewayDropIn).
// Type=notify: the program reports READY=1 once its management endpoint
// listens and the configuration is loaded, so "active" means the gateway
// serves (with Type=simple a restart is active before the socket
// exists).
func (g Gateway) Base() []byte {
	return []byte(BaseMarker + " of the gateway: rendered by the daemon from its configuration (gateway.*); hardening lives in " + g.Unit + ".d/. Do not edit.\n" +
		"[Unit]\nDescription=airctl gateway (" + g.Program + ")\nAfter=network.target\n\n" +
		"[Service]\nType=notify\nNotifyAccess=main\nUser=" + g.User + "\n" +
		"ExecStart=" + strings.Join(append([]string{g.Program}, g.Args...), " ") + "\n" +
		"Restart=on-failure\nRestartSec=3s\n" +
		"RuntimeDirectory=" + g.RuntimeDir + "\nRuntimeDirectoryMode=0750\n" +
		"StateDirectory=" + g.StateDir() + "\n" +
		"Environment=XDG_DATA_HOME=/var/lib/" + g.StateDir() + " XDG_CONFIG_HOME=/var/lib/" + g.StateDir() + "\n" +
		"AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\n\n" +
		"[Install]\nWantedBy=multi-user.target\n")
}

// gatewayDropInKeys are the only settings of the gateway's drop-in: the
// hardening and the group. Nothing that changes what runs or as whom
// (ExecStart*, User, Environment, capabilities …): the base unit holds
// those; Group= is accepted with one value only (CheckGatewayDropIn).
var gatewayDropInKeys = []string{"NoNewPrivileges", "ProtectSystem", "ProtectHome", "PrivateTmp", "PrivateDevices",
	"ProtectKernelTunables", "ProtectKernelModules", "ProtectControlGroups", "RestrictSUIDSGID", "LockPersonality", "RestrictNamespaces", "Group"}

// CheckGatewayDropIn is the floor of the gateway's drop-in: [Service]
// hardening settings only, every one of them set to its required value
// (NoNewPrivileges=yes), and Group= set to group, the daemon's
// gateway.group (its members reach the management socket; nothing else
// is shared with them). The generic CheckDropIn does not apply: the
// gateway's program and account are in its base unit.
func CheckGatewayDropIn(content, group string) error {
	section := ""
	last := map[string]string{}
	for i, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasSuffix(line, "\\") {
			return fmt.Errorf("line %d: continuation lines are not allowed", i+1)
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			if section = line[1 : len(line)-1]; section != "Service" {
				return fmt.Errorf("line %d: section [%s] is not allowed in the gateway drop-in", i+1, section)
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return fmt.Errorf("line %d: not a setting", i+1)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if !slices.Contains(gatewayDropInKeys, k) {
			return fmt.Errorf("line %d: %s= is not allowed in the gateway drop-in (the daemon's base unit sets the program and the account)", i+1, k)
		}
		last[k] = v
	}
	for k, want := range hardening {
		if last[k] != want {
			return fmt.Errorf("%s= must be %s", k, want)
		}
	}
	if last["NoNewPrivileges"] != "yes" {
		return fmt.Errorf("NoNewPrivileges= must be yes")
	}
	if last["Group"] != group {
		return fmt.Errorf("the drop-in must set Group=%s (gateway.group)", group)
	}
	return nil
}

// PathEntry is one path as lstat sees it (a symlink is not followed).
type PathEntry struct {
	UID     uint32
	Mode    uint32 // permission bits
	Dir     bool
	Regular bool
	Link    string // a symlink's target, "" otherwise
}

// maxLinks bounds symlink resolution.
const maxLinks = 40

// CheckTrustedProgram holds a program to the gateway's trust rule: every
// directory from / down to it and the program itself are owned by root
// and writable by neither group nor others; a symlink on the way (owned by
// root) is resolved and the path it leads to is held to the same rule, so
// is the final target, which must be a regular file.
func CheckTrustedProgram(abs string, lstat func(p string) (PathEntry, error)) error {
	if !strings.HasPrefix(abs, "/") || path.Clean(abs) != abs {
		return fmt.Errorf("%s: not a normalized absolute path", abs)
	}
	trusted := func(p string, e PathEntry) error {
		if e.UID != 0 || e.Mode&0o022 != 0 {
			return fmt.Errorf("%s must be owned by root and not group/other writable (owner %d, mode %o)", p, e.UID, e.Mode)
		}
		return nil
	}
	root, err := lstat("/")
	if err != nil {
		return err
	}
	if err := trusted("/", root); err != nil {
		return err
	}
	cur := abs
	for hops := 0; ; {
		parts := strings.Split(strings.TrimPrefix(cur, "/"), "/")
		sofar := "/"
		resolved := false
		for i, c := range parts {
			sofar = path.Join(sofar, c)
			e, err := lstat(sofar)
			if err != nil {
				return err
			}
			if e.Link != "" {
				if e.UID != 0 {
					return fmt.Errorf("%s: symlink not owned by root (owner %d)", sofar, e.UID)
				}
				if hops++; hops > maxLinks {
					return fmt.Errorf("%s: too many symlinks", abs)
				}
				target := e.Link
				if !path.IsAbs(target) {
					target = path.Join(path.Dir(sofar), target)
				}
				cur = path.Clean(path.Join(append([]string{target}, parts[i+1:]...)...))
				resolved = true
				break
			}
			if err := trusted(sofar, e); err != nil {
				return err
			}
			if i == len(parts)-1 {
				if !e.Regular {
					return fmt.Errorf("%s is not a regular file", sofar)
				}
				return nil
			}
			if !e.Dir {
				return fmt.Errorf("%s is not a directory", sofar)
			}
		}
		if !resolved {
			return nil
		}
	}
}
