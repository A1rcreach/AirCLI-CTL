package layout

import "testing"

// Everything AirCreach keeps lies below <root>/.airctl: configuration,
// state (with the initial password), binaries and the managed gateway.
func TestSelfContained(t *testing.T) {
	l := Layout{Root: "/srv/ac"}
	for got, want := range map[string]string{
		l.Config():           "/srv/ac/.airctl/etc/config.json",
		l.CTLServiceConfig(): "/srv/ac/.airctl/etc/ctl-service.json",
		l.GatewayProgram():   "/srv/ac/.airctl/libexec/gateway",
		l.InitialPassword():  "/srv/ac/.airctl/state/admin-initial-password",
		l.ControlDB():        "/srv/ac/.airctl/control/data/ctl.db",
		l.Binary("1.0.0"):    "/srv/ac/.airctl/bin/airctl-1.0.0",
	} {
		if got != want {
			t.Errorf("%s, want %s", got, want)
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
