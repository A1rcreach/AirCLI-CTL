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

// The gateway of the acceptance config (the daemon's: admin socket, file,
// unit). The CTL service renders the sites; its console route reaches the
// CTL service's own HTTP listener (ctlHTTPAddr).
//
// The gateway of the acceptance config: Caddy's admin API is fakecaddy on
// a unix socket (no Caddy in the harness); the daemon drives it exactly as
// it would drive Caddy (POST /adapt, POST /load).
const (
	gwUser   = "caddyacc"
	gwDir    = "/etc/caddy-acc"
	gwConfig = gwDir + "/airctl.caddyfile"
	gwAdmin  = "/run/caddy-acc/admin.sock"
)

var gwCaddy *fakecaddy.Admin

func startCaddy() {
	must("mkdir", "-p", "/run/caddy-acc")
	a, err := fakecaddy.Serve(gwAdmin)
	if err != nil {
		panic(err)
	}
	gwCaddy = a
}

func TestG_GatewayApplyLoadsThroughCaddyAdmin(t *testing.T) {
	gwCaddy.SetFail(false)
	deny(t, api.CodeDenied, "alice", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
	conf := readFile(t, gwConfig)
	if !strings.Contains(conf, "admin unix/"+gwAdmin) || !strings.Contains(conf, "reverse_proxy "+ctlHTTPAddr) {
		t.Fatalf("installed configuration:\n%s", conf)
	}
	if gwCaddy.Current() != conf {
		t.Fatalf("caddy was not loaded with the installed configuration")
	}
	fi, err := os.Stat(gwConfig)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 || fi.Sys().(*syscall.Stat_t).Uid == 0 {
		t.Fatalf("configuration mode %o owner %d", fi.Mode().Perm(), fi.Sys().(*syscall.Stat_t).Uid)
	}
	// Caddy refuses the load: apply fails and the previous configuration
	// is back on disk and in Caddy.
	ok(t, "adm1", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--host", "www.acc.example.org", "--route", "/=console", "--yes")
	gwCaddy.SetFail(true)
	deny(t, api.CodeUnit, "adm1", "gateway", "apply", "--yes")
	gwCaddy.SetFail(false)
	if readFile(t, gwConfig) != conf || gwCaddy.Current() != conf {
		t.Fatal("configuration not restored after a failed load")
	}
	ok(t, "adm1", "gateway", "site", "delete", "acc", "--yes")
}
