package machine

import (
	"io/fs"
	"strings"
	"testing"
)

var testGateway = Gateway{Unit: "gateway-caddy.service", Program: "/usr/bin/caddy", Config: "/etc/caddy/airctl.caddyfile",
	AdminSocket: "/run/caddy/admin.sock", User: "caddy"}

// The daemon renders the gateway's base unit from its own configuration:
// the program is ExecStart, the account User=, the admin socket's
// directory RuntimeDirectory=; it is marked as airctl's base.
func TestGatewayBaseUnitRender(t *testing.T) {
	b := string(testGateway.Base())
	for _, want := range []string{BaseMarker, "\nUser=caddy\n", "\nExecStart=/usr/bin/caddy run --config /etc/caddy/airctl.caddyfile --adapter caddyfile\n",
		"\nRuntimeDirectory=caddy\n", "\nStateDirectory=gateway-caddy\n", "\n[Install]\nWantedBy=multi-user.target\n"} {
		if !strings.Contains(b, want) {
			t.Errorf("base unit lacks %q:\n%s", want, b)
		}
	}
	if !strings.HasPrefix(b, BaseMarker) || strings.Count(b, "ExecStart=") != 1 {
		t.Fatalf("base unit:\n%s", b)
	}
}

const gatewayHardening = "[Service]\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\n" +
	"ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nRestrictNamespaces=yes\n"

// The gateway's drop-in carries hardening only: anything that changes
// the program or the account is refused, and so is weaker hardening.
func TestGatewayDropInRejectsExec(t *testing.T) {
	if err := CheckGatewayDropIn(gatewayHardening); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"ExecStart=/tmp/x", "ExecStart=", "ExecStartPre=/bin/true", "ExecStartPost=/bin/true", "ExecReload=/bin/kill",
		"User=root", "Group=root", "DynamicUser=yes", "Environment=PATH=/tmp", "AmbientCapabilities=CAP_SYS_ADMIN", "CapabilityBoundingSet=",
		"SupplementaryGroups=sudo", "WorkingDirectory=/tmp", "LoadCredentialEncrypted=x"} {
		if err := CheckGatewayDropIn(gatewayHardening + extra + "\n"); err == nil {
			t.Errorf("%s accepted", extra)
		}
	}
	if err := CheckGatewayDropIn(strings.Replace(gatewayHardening, "NoNewPrivileges=yes", "NoNewPrivileges=no", 1)); err == nil {
		t.Error("relaxed hardening accepted")
	}
	if err := CheckGatewayDropIn("[Unit]\nDescription=x\n" + gatewayHardening); err == nil {
		t.Error("[Unit] accepted")
	}
}

// fakeTree is a filesystem for CheckTrustedProgram: path → entry.
type fakeTree map[string]PathEntry

func (f fakeTree) lstat(p string) (PathEntry, error) {
	if e, ok := f[p]; ok {
		return e, nil
	}
	return PathEntry{}, fs.ErrNotExist
}

func dir() PathEntry          { return PathEntry{Dir: true, Mode: 0o755} }
func prog() PathEntry         { return PathEntry{Regular: true, Mode: 0o755} }
func link(t string) PathEntry { return PathEntry{Link: t, Mode: 0o777} }

// The gateway program's whole chain is root's: a writable directory on
// the way, a symlink into a writable place, a program others may write or
// own refuse it; a root-owned symlink chain to a root-owned file passes.
func TestGatewayProgramChain(t *testing.T) {
	base := func() fakeTree {
		return fakeTree{"/": dir(), "/usr": dir(), "/usr/bin": dir(), "/usr/bin/caddy": prog(),
			"/opt": dir(), "/opt/caddy": dir(), "/opt/caddy/caddy": prog(), "/tmp": {Dir: true, Mode: 0o1777}, "/tmp/caddy": prog(),
			"/bin": link("usr/bin"), "/home": dir(), "/home/u": {Dir: true, Mode: 0o755, UID: 1000}, "/home/u/caddy": prog()}
	}
	ok := func(name, p string, tr fakeTree) {
		t.Helper()
		if err := CheckTrustedProgram(p, tr.lstat); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := func(name, p string, tr fakeTree) {
		t.Helper()
		if err := CheckTrustedProgram(p, tr.lstat); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	ok("plain", "/usr/bin/caddy", base())
	ok("symlinked directory", "/bin/caddy", base())
	tr := base()
	tr["/usr/bin/caddy"] = link("/opt/caddy/caddy")
	ok("symlink to a sealed place", "/usr/bin/caddy", tr)

	tr = base()
	tr["/usr/bin"] = PathEntry{Dir: true, Mode: 0o775}
	bad("group-writable parent", "/usr/bin/caddy", tr)
	tr = base()
	tr["/usr"] = PathEntry{Dir: true, Mode: 0o757}
	bad("other-writable grandparent", "/usr/bin/caddy", tr)
	tr = base()
	tr["/"] = PathEntry{Dir: true, Mode: 0o777}
	bad("writable root", "/usr/bin/caddy", tr)
	tr = base()
	tr["/usr/bin/caddy"] = link("/tmp/caddy")
	bad("symlink into /tmp", "/usr/bin/caddy", tr)
	tr = base()
	tr["/usr/bin/caddy"] = link("../../home/u/caddy")
	bad("symlink into a user's directory", "/usr/bin/caddy", tr)
	tr = base()
	tr["/usr/bin/caddy"] = PathEntry{Link: "/opt/caddy/caddy", UID: 1000}
	bad("symlink owned by a user", "/usr/bin/caddy", tr)
	tr = base()
	tr["/usr/bin/caddy"] = PathEntry{Regular: true, Mode: 0o775}
	bad("group-writable program", "/usr/bin/caddy", tr)
	tr = base()
	tr["/usr/bin/caddy"] = PathEntry{Regular: true, Mode: 0o755, UID: 1000}
	bad("program owned by a user", "/usr/bin/caddy", tr)
	tr = base()
	tr["/usr/bin/caddy"] = link("/usr/bin/caddy")
	bad("symlink loop", "/usr/bin/caddy", tr)
	bad("directory", "/usr/bin", base())
	bad("missing", "/usr/bin/nope", base())
	bad("relative", "usr/bin/caddy", base())
}
