package machine

import (
	"io/fs"
	"strings"
	"testing"
)

var testGateway = Gateway{Unit: "airctl-gateway.service", Program: "/usr/bin/gw", Args: []string{"run", "--config", "/etc/gw/startup"},
	Config: "/etc/gw/startup", RuntimeDir: "airctl-gateway", User: "gw", Group: "airctl-gateway"}

// The daemon renders the gateway's base unit from its own configuration:
// the program and its arguments are ExecStart, the account User=, the
// runtime directory RuntimeDirectory=; it is marked as airctl's base.
func TestGatewayBaseUnitRender(t *testing.T) {
	b := string(testGateway.Base())
	for _, want := range []string{BaseMarker, "\nUser=gw\n", "\nExecStart=/usr/bin/gw run --config /etc/gw/startup\n",
		"\nRuntimeDirectory=airctl-gateway\nRuntimeDirectoryMode=0750\n", "\nStateDirectory=airctl-gateway\n", "\n[Install]\nWantedBy=multi-user.target\n"} {
		if !strings.Contains(b, want) {
			t.Errorf("base unit lacks %q:\n%s", want, b)
		}
	}
	if !strings.HasPrefix(b, BaseMarker) || strings.Count(b, "ExecStart=") != 1 {
		t.Fatalf("base unit:\n%s", b)
	}
}

const gatewayHardening = "[Service]\nNoNewPrivileges=yes\nProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nPrivateDevices=yes\n" +
	"ProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\nRestrictNamespaces=yes\n" +
	"Group=airctl-gateway\n"

// The gateway's drop-in carries hardening and the configured group only:
// anything that changes the program or the account is refused, and so is
// weaker hardening, another group or none.
func TestGatewayDropInRejectsExec(t *testing.T) {
	if err := CheckGatewayDropIn(gatewayHardening, "airctl-gateway"); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"ExecStart=/tmp/x", "ExecStart=", "ExecStartPre=/bin/true", "ExecStartPost=/bin/true", "ExecReload=/bin/kill",
		"User=root", "Group=root", "DynamicUser=yes", "Environment=PATH=/tmp", "AmbientCapabilities=CAP_SYS_ADMIN", "CapabilityBoundingSet=",
		"SupplementaryGroups=sudo", "WorkingDirectory=/tmp", "LoadCredentialEncrypted=x"} {
		if err := CheckGatewayDropIn(gatewayHardening+extra+"\n", "airctl-gateway"); err == nil {
			t.Errorf("%s accepted", extra)
		}
	}
	if err := CheckGatewayDropIn(strings.Replace(gatewayHardening, "NoNewPrivileges=yes", "NoNewPrivileges=no", 1), "airctl-gateway"); err == nil {
		t.Error("relaxed hardening accepted")
	}
	if err := CheckGatewayDropIn("[Unit]\nDescription=x\n"+gatewayHardening, "airctl-gateway"); err == nil {
		t.Error("[Unit] accepted")
	}
	if err := CheckGatewayDropIn(strings.Replace(gatewayHardening, "Group=airctl-gateway\n", "", 1), "airctl-gateway"); err == nil {
		t.Error("a drop-in without the group accepted")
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
		return fakeTree{"/": dir(), "/usr": dir(), "/usr/bin": dir(), "/usr/bin/gw": prog(),
			"/opt": dir(), "/opt/gw": dir(), "/opt/gw/gw": prog(), "/tmp": {Dir: true, Mode: 0o1777}, "/tmp/gw": prog(),
			"/bin": link("usr/bin"), "/home": dir(), "/home/u": {Dir: true, Mode: 0o755, UID: 1000}, "/home/u/gw": prog()}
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
	ok("plain", "/usr/bin/gw", base())
	ok("symlinked directory", "/bin/gw", base())
	tr := base()
	tr["/usr/bin/gw"] = link("/opt/gw/gw")
	ok("symlink to a sealed place", "/usr/bin/gw", tr)

	tr = base()
	tr["/usr/bin"] = PathEntry{Dir: true, Mode: 0o775}
	bad("group-writable parent", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr"] = PathEntry{Dir: true, Mode: 0o757}
	bad("other-writable grandparent", "/usr/bin/gw", tr)
	tr = base()
	tr["/"] = PathEntry{Dir: true, Mode: 0o777}
	bad("writable root", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr/bin/gw"] = link("/tmp/gw")
	bad("symlink into /tmp", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr/bin/gw"] = link("../../home/u/gw")
	bad("symlink into a user's directory", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr/bin/gw"] = PathEntry{Link: "/opt/gw/gw", UID: 1000}
	bad("symlink owned by a user", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr/bin/gw"] = PathEntry{Regular: true, Mode: 0o775}
	bad("group-writable program", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr/bin/gw"] = PathEntry{Regular: true, Mode: 0o755, UID: 1000}
	bad("program owned by a user", "/usr/bin/gw", tr)
	tr = base()
	tr["/usr/bin/gw"] = link("/usr/bin/gw")
	bad("symlink loop", "/usr/bin/gw", tr)
	bad("directory", "/usr/bin", base())
	bad("missing", "/usr/bin/nope", base())
	bad("relative", "usr/bin/gw", base())
}
