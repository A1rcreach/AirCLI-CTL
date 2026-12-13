//go:build harness

package acceptance

import (
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
)

// The gateway of the acceptance config (the daemon's: unit, program,
// admin socket, file, account). The program is airctl-fakecaddy (no Caddy
// in the harness) installed root-owned as gateway.program: setup runs
// gateway install, so the real systemd runs it from the base unit the
// daemon renders, and the daemon drives its admin API exactly as it would
// drive Caddy's (POST /adapt, POST /load). The tests read what it runs
// through that API too (GET /config/). The CTL service renders the sites;
// its console route reaches the CTL service's own HTTP listener
// (ctlHTTPAddr).
const (
	gwUnit   = "gateway-caddy.service"
	gwUser   = "caddyacc"
	gwDir    = "/etc/caddy-acc"
	gwConfig = gwDir + "/airctl.caddyfile"
	gwAdmin  = "/run/caddy-acc/admin.sock"
	// gwSites is the site blocks the daemon stores (proxy.apply)
	gwSites = root + "/.system/state/gateway-sites.caddy"
	// gwProgram is airctl-fakecaddy installed root-owned (gateway.program)
	gwProgram = "/usr/local/libexec/airctl-acc/caddy"
)

// caddyRuns reports whether Caddy runs conf (the startup block followed
// by the stored sites, as the daemon composes them without certificates), read through its admin API
// (GET /config/ against POST /adapt of conf).
func caddyRuns(conf string) bool {
	running, err := fakecaddy.Running(gwAdmin)
	if err != nil {
		return false
	}
	want, err := fakecaddy.Adapted(gwAdmin, conf)
	return err == nil && running == want
}

func TestG_GatewayApplyLoadsThroughCaddyAdmin(t *testing.T) {
	base := readFile(t, "/etc/systemd/system/"+gwUnit)
	if !strings.Contains(base, "ExecStart="+gwProgram+" run --config "+gwConfig+" --adapter caddyfile") || !strings.Contains(base, "User="+gwUser) {
		t.Fatalf("gateway base unit:\n%s", base)
	}
	if drop := readFile(t, "/etc/systemd/system/"+gwUnit+".d/50-airctl.conf"); strings.Contains(drop, "ExecStart") || strings.Contains(drop, "User=") {
		t.Fatalf("gateway drop-in:\n%s", drop)
	}
	deny(t, api.CodeDenied, "alice", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
	// the file the gateway starts from: the global block only (no
	// autosave); the sites are the daemon's, loaded behind that block
	start := readFile(t, gwConfig)
	if !strings.Contains(start, "admin unix/"+gwAdmin) || !strings.Contains(start, "persist_config off") || strings.Contains(start, "reverse_proxy") {
		t.Fatalf("startup configuration:\n%s", start)
	}
	conf := readFile(t, gwSites)
	if !strings.Contains(conf, "reverse_proxy "+ctlHTTPAddr) {
		t.Fatalf("stored sites:\n%s", conf)
	}
	if !caddyRuns(start + conf) {
		t.Fatalf("caddy was not loaded with the stored sites")
	}
	for _, f := range []struct {
		path string
		mode os.FileMode
		root bool
	}{{gwConfig, 0o640, false}, {gwSites, 0o600, true}} {
		fi, err := os.Stat(f.path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != f.mode || (fi.Sys().(*syscall.Stat_t).Uid == 0) != f.root {
			t.Fatalf("%s mode %o owner %d", f.path, fi.Mode().Perm(), fi.Sys().(*syscall.Stat_t).Uid)
		}
	}
	// Caddy refuses the load: apply fails and the previous sites are back
	// on disk and in Caddy.
	ok(t, "adm1", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--host", fakecaddy.LoadRefusedHost, "--route", "/=console", "--yes")
	deny(t, api.CodeUnit, "adm1", "gateway", "apply", "--yes")
	if readFile(t, gwSites) != conf || !caddyRuns(start+conf) {
		t.Fatal("sites not restored after a failed load")
	}
	ok(t, "adm1", "gateway", "site", "delete", "acc", "--yes")
}
