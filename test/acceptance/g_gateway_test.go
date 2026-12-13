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
// arguments, runtime directory, file, account; the placement root in the
// runtime directory). The program is airctl-fakecaddy (no Caddy in the
// harness) installed root-owned as gateway.program: setup runs gateway
// install, so the real systemd runs it from the base unit the daemon
// renders with the startup configuration the CTL service rendered, and
// the CTL service drives its management socket exactly as it would
// drive Caddy's (POST /adapt, POST /load, GET /config/) and checks the
// TLS it serves (fakecaddy.TLSAddr). The console route reaches the CTL
// service's own HTTP listener (ctlHTTPAddr).
const (
	gwUnit    = "gateway-caddy.service"
	gwUser    = "caddyacc"
	gwDir     = "/etc/caddy-acc"
	gwConfig  = gwDir + "/airctl.caddyfile"
	gwRuntime = "caddy-acc"
	gwAdmin   = "/run/" + gwRuntime + "/admin.sock"
	gwPlaced  = "/run/" + gwRuntime + "/certs"
	// gwProgram is airctl-fakecaddy installed root-owned (gateway.program)
	gwProgram = "/usr/local/libexec/airctl-acc/caddy"
	// gwGroup is the gateway's group (the daemon's default gateway.group)
	gwGroup = "airctl-gateway"
)

// caddyConf is the configuration fakecaddy runs, read through its
// management socket.
func caddyConf(t *testing.T) string {
	t.Helper()
	running, err := fakecaddy.Running(gwAdmin)
	if err != nil {
		t.Fatal(err)
	}
	return running
}

// caddyConfOK is caddyConf, "" while the management socket does not
// answer (a gateway restarting).
func caddyConfOK() string {
	running, _ := fakecaddy.Running(gwAdmin)
	return running
}

func TestG_GatewayApplyLoadsThroughCaddyAdmin(t *testing.T) {
	base := readFile(t, "/etc/systemd/system/"+gwUnit)
	if !strings.Contains(base, "ExecStart="+gwProgram+" run --config "+gwConfig+" --adapter caddyfile") || !strings.Contains(base, "User="+gwUser) || !strings.Contains(base, "RuntimeDirectoryMode=0750") {
		t.Fatalf("gateway base unit:\n%s", base)
	}
	if drop := readFile(t, "/etc/systemd/system/"+gwUnit+".d/50-airctl.conf"); strings.Contains(drop, "ExecStart") || strings.Contains(drop, "User=") || !strings.Contains(drop, "Group="+gwGroup) {
		t.Fatalf("gateway drop-in:\n%s", drop)
	}
	if !memberOf(gwGroup, linkUser) {
		t.Fatalf("%s is not a member of %s", linkUser, gwGroup)
	}
	// the management socket: 0660 of the gateway's group
	mode, owner := stat(t, gwAdmin)
	if mode.Perm() != 0o660 || owner != gwUser+":"+gwGroup {
		t.Fatalf("management socket %v %s", mode, owner)
	}
	deny(t, api.CodeDenied, "alice", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
	// the file the gateway starts from: the global block only (no
	// autosave) the CTL service rendered
	start := readFile(t, gwConfig)
	if !strings.Contains(start, "admin unix/"+gwAdmin+"|0660") || !strings.Contains(start, "persist_config off") || strings.Contains(start, "reverse_proxy") {
		t.Fatalf("startup configuration:\n%s", start)
	}
	fi, err := os.Stat(gwConfig)
	if err != nil || fi.Mode().Perm() != 0o640 || fi.Sys().(*syscall.Stat_t).Uid == 0 {
		t.Fatalf("%s %v %v", gwConfig, fi, err)
	}
	conf := caddyConf(t)
	if !strings.Contains(conf, "acc.example.org") {
		t.Fatalf("caddy runs:\n%s", conf)
	}
	// Caddy refuses the load: apply fails and the gateway runs what last
	// passed again
	ok(t, "adm1", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--host", fakecaddy.LoadRefusedHost, "--route", "/=console", "--yes")
	deny(t, api.CodeUnit, "adm1", "gateway", "apply", "--yes")
	if caddyConf(t) != conf {
		t.Fatal("the gateway does not run what last passed after a failed load")
	}
	ok(t, "adm1", "gateway", "site", "delete", "acc", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
}
