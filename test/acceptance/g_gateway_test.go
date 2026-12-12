//go:build harness

package acceptance

import (
	"context"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// The gateway section of the acceptance config: /bin/true stands in for
// "caddy validate" (no Caddy in the harness); the gateway service is an
// adopted vendor unit with ExecReload=, so gateway.apply reloads a real
// running unit over D-Bus.
const (
	gwService = "gwacc"
	gwUser    = "caddyacc"
	gwDir     = "/etc/caddy-acc"
	gwConfig  = gwDir + "/airctl.caddyfile"
	gwConsole = "/run/airctl-ctl/http.sock"
	gwUnitTxt = "[Service]\nExecStart=/usr/bin/sleep infinity\nExecReload=/bin/true\n"
)

// gwReady registers and starts the gateway service (idempotent).
func gwReady(t *testing.T) uint32 {
	t.Helper()
	if _, err := os.Stat("/etc/systemd/system/" + gwService + ".service"); err != nil {
		writeUnit(t, gwService+".service", gwUnitTxt)
		q("service", "create", gwService, "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity")
		q("service", "adopt", gwService+".service", "--name", gwService, "--kind", "server")
	}
	ctx := context.Background()
	if _, err := units(t).Start(ctx, gwService+".service"); err != nil {
		t.Fatal(err)
	}
	st, err := units(t).Status(ctx, gwService+".service")
	if err != nil || st.ActiveState != "active" {
		t.Fatalf("gateway unit %+v %v", st, err)
	}
	return st.MainPID
}

func TestG_GatewayApplyReloadsRealUnit(t *testing.T) {
	pid := gwReady(t)
	deny(t, api.CodeDenied, "alice", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
	conf := readFile(t, gwConfig)
	if !strings.Contains(conf, "acc.example.org {") || !strings.Contains(conf, "reverse_proxy unix/"+gwConsole) {
		t.Fatalf("installed configuration:\n%s", conf)
	}
	fi, err := os.Stat(gwConfig)
	if err != nil {
		t.Fatal(err)
	}
	owner := fi.Sys().(*syscall.Stat_t).Uid
	if fi.Mode().Perm() != 0o640 || owner == 0 {
		t.Fatalf("configuration mode %o owner %d", fi.Mode().Perm(), owner)
	}
	st, _ := units(t).Status(context.Background(), gwService+".service")
	if st.ActiveState != "active" || st.MainPID != pid {
		t.Fatalf("apply restarted the gateway instead of reloading it: %+v (pid was %d)", st, pid)
	}
	// A stopped gateway cannot reload: apply fails and puts the previous
	// configuration back.
	ok(t, "adm1", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--host", "www.acc.example.org", "--route", "/=console", "--yes")
	if _, err := units(t).Stop(context.Background(), gwService+".service"); err != nil {
		t.Fatal(err)
	}
	deny(t, api.CodeUnit, "adm1", "gateway", "apply", "--yes")
	if readFile(t, gwConfig) != conf {
		t.Fatal("configuration not restored after a failed reload")
	}
	ok(t, "adm1", "gateway", "site", "delete", "acc", "--yes")
}
