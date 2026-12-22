package layout

import (
	"strings"
	"testing"
)

// Everything AirCreach keeps lies below <root>/.airctl, each kind of file
// in the directory named for it.
func TestSelfContained(t *testing.T) {
	l := Layout{Root: "/srv/ac"}
	for got, want := range map[string]string{
		l.Config():           "/srv/ac/.airctl/etc/config.json",
		l.Installed():        "/srv/ac/.airctl/etc/installed.json",
		l.CTLServiceConfig(): "/srv/ac/.airctl/etc/ctl-service.json",
		l.GatewayProgram():   "/srv/ac/.airctl/programs/gateway",
		l.DB():               "/srv/ac/.airctl/data/host/airctl.db",
		l.Tasks():            "/srv/ac/.airctl/data/host/tasks",
		l.ControlDB():        "/srv/ac/.airctl/data/control/ctl.db",
		l.ServiceSecrets():   "/srv/ac/.airctl/secrets/services",
		l.CredFile("o", "n"): "/srv/ac/.airctl/secrets/creds/o/n.cred",
		l.Certs():            "/srv/ac/.airctl/secrets/certs",
		l.Keys():             "/srv/ac/.airctl/secrets/keys",
		l.LinkCA():           "/srv/ac/.airctl/secrets/linkca",
		l.Channels():         "/srv/ac/.airctl/secrets/channels",
		l.InitialPassword():  "/srv/ac/.airctl/secrets/admin-initial-password",
		l.ServiceBackups():   "/srv/ac/.airctl/backups/services",
		l.OperationBackups(): "/srv/ac/.airctl/backups/operations",
		l.InstallSnapshots(): "/srv/ac/.airctl/backups/installs",
		l.Tmp():              "/srv/ac/.airctl/tmp",
		l.Binary("1.0.0"):    "/srv/ac/.airctl/bin/airctl-1.0.0",
	} {
		if got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
}

// The tree keeps its access boundaries: parents come first, every
// directory lies below .airctl, the traverse-only parents cannot be
// listed, only data/control belongs to the control service, only
// secrets/channels is readable by its group and only backups/services by
// ops; everything else is root's alone.
func TestTreeBoundaries(t *testing.T) {
	l := Layout{Root: "/r"}
	seen := map[string]Dir{}
	for _, d := range l.Tree() {
		if d.Path != l.Airctl() {
			parent, ok := seen[d.Path[:strings.LastIndex(d.Path, "/")]]
			if !ok {
				t.Fatalf("%s comes before its parent", d.Path)
			}
			if parent.Mode&0o001 == 0 {
				t.Errorf("%s: parent %s not traversable", d.Path, parent.Path)
			}
		}
		seen[d.Path] = d
	}
	for _, p := range []string{l.Data(), l.Secrets(), l.Backups()} {
		if d := seen[p]; d.Mode != TraverseMode || d.Owner != Root || d.Group != Root {
			t.Errorf("%s: %+v, want root:root traverse only", p, d)
		}
	}
	shared := map[string]Dir{
		l.ControlData():    {Owner: Control, Group: Control, Mode: 0o700},
		l.Channels():       {Owner: Root, Group: Control, Mode: 0o750},
		l.ServiceBackups(): {Owner: Root, Group: Ops, Mode: 0o2750},
	}
	for p, d := range seen {
		if want, ok := shared[p]; ok {
			if d.Owner != want.Owner || d.Group != want.Group || d.Mode != want.Mode {
				t.Errorf("%s: %+v, want %+v", p, d, want)
			}
			continue
		}
		if d.Owner != Root || d.Group != Root {
			t.Errorf("%s belongs to %d:%d, want root", p, d.Owner, d.Group)
		}
		if d.Mode&0o022 != 0 {
			t.Errorf("%s: mode %o writable by others", p, d.Mode)
		}
	}
	for _, p := range []string{l.HostData(), l.ServiceSecrets(), l.Creds(), l.Certs(), l.Keys(), l.LinkCA(), l.OperationBackups(), l.InstallSnapshots(), l.Tmp()} {
		if seen[p].Mode != PrivateDirMode {
			t.Errorf("%s: mode %o, want 0700", p, seen[p].Mode)
		}
	}
}

// RootOf finds the tree of a release binary and nothing else.
func TestRootOf(t *testing.T) {
	for exe, want := range map[string]string{
		"/aircreach/.airctl/bin/airctl-1.0.1": "/aircreach",
		"/srv/ac/.airctl/bin/airctl-2.0.0":    "/srv/ac",
		"/usr/local/bin/airctl":               "",
		"/tmp/airctl":                         "",
		"/srv/ac/.airctl/bin/other":           "",
		"/srv/ac/bin/airctl-1.0.0":            "",
		"relative/.airctl/bin/airctl-1":       "",
	} {
		root, ok := RootOf(exe)
		if root != want || ok != (want != "") {
			t.Errorf("%s: %q %v, want %q", exe, root, ok, want)
		}
	}
}
