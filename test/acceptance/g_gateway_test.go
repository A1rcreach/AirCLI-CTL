//go:build harness

package acceptance

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/wait"
)

// The gateway of the acceptance config: the control service's child. The
// program is airctl-fakecaddy (no Caddy in the harness) installed
// root-owned as the control service's gateway.program; admin install wrote
// the two socket units (web.gateway_listen: fakecaddy.HTTPAddr and
// fakecaddy.TLSAddr) and the CTL unit's drop-in that passes them, so the
// real systemd binds the public listeners and the control service hands them
// to every generation it starts (confined by Landlock through airctl
// sandbox-exec). Each generation has its own directory under gwDir: its
// startup file and its management socket, which the control service drives
// exactly as it would drive Caddy's (POST /adapt, POST /load, GET
// /config/). The placement root is in the control service's runtime
// directory. The console route reaches the control service's own HTTP
// listener (ctlHTTPAddr).
const (
	gwDir    = "/run/airctl-ctl/gateway"
	gwPlaced = "/run/airctl-ctl/certs"
	// gwProgram is airctl-fakecaddy installed root-owned (gateway.program)
	gwProgram = "/usr/local/libexec/airctl-acc/caddy"
)

// gwRunningStatus is gateway status ("" phase while the control service does
// not answer).
func gwRunningStatus() api.GatewayStatusResult {
	var st api.GatewayStatusResult
	r := as("root", "gateway", "status")
	if r.Code == 0 {
		_ = json.Unmarshal([]byte(r.Out), &st)
	}
	return st
}

// gwGenDir is generation n's directory.
func gwGenDir(n uint64) string { return filepath.Join(gwDir, "gen-"+strconv.FormatUint(n, 10)) }

// gatewayRunning waits up to 20 s for a running generation and returns
// its status.
func gatewayRunning(t *testing.T) api.GatewayStatusResult {
	t.Helper()
	return gatewayRunningWhere(t, "a running generation", func(api.GatewayStatusResult) bool { return true })
}

// gatewayRunningWhere waits up to 20 s for a running generation that
// passes cond.
func gatewayRunningWhere(t *testing.T, what string, cond func(api.GatewayStatusResult) bool) api.GatewayStatusResult {
	t.Helper()
	var st api.GatewayStatusResult
	wait.EventuallyWithin(t, "gateway "+what, 20*time.Second, func() bool {
		st = gwRunningStatus()
		return st.Phase == "running" && st.PID != 0 && exists(filepath.Join(gwGenDir(st.Generation), "admin.sock")) && cond(st)
	})
	return st
}

// gwAdmin is the running generation's management socket.
func gwAdmin(t *testing.T) string {
	t.Helper()
	return filepath.Join(gwGenDir(gatewayRunning(t).Generation), "admin.sock")
}

// caddyConf is the configuration fakecaddy runs, read through its
// management socket.
func caddyConf(t *testing.T) string {
	t.Helper()
	running, err := fakecaddy.Running(gwAdmin(t))
	if err != nil {
		t.Fatal(err)
	}
	return running
}

// caddyConfOK is caddyConf, "" while no generation answers.
func caddyConfOK() string {
	st := gwRunningStatus()
	if st.Phase != "running" {
		return ""
	}
	running, _ := fakecaddy.Running(filepath.Join(gwGenDir(st.Generation), "admin.sock"))
	return running
}

// procField is a field of /proc/<pid>/status ("" when the process is
// gone).
func procField(pid int, field string) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, field+":"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// G-CHILD: admin install wrote the gateway's socket units and the CTL
// unit's drop-in; the gateway runs as the control service's child, under the
// control service's account, with no_new_privs and Landlock, from its
// generation's startup file (the management socket 0600), and serves the
// public listeners systemd binds.
func TestG_GatewayIsTheCTLServiceChild(t *testing.T) {
	for _, s := range []struct{ unit, name, addr string }{{"airctl-http.socket", "http", fakecaddy.HTTPAddr}, {"airctl-https.socket", "https", fakecaddy.TLSAddr}} {
		u := readFile(t, "/etc/systemd/system/"+s.unit)
		if !strings.Contains(u, "ListenStream="+s.addr+"\n") || !strings.Contains(u, "FileDescriptorName="+s.name+"\n") || !strings.Contains(u, "Service="+ctlServiceUnit+"\n") {
			t.Fatalf("%s:\n%s", s.unit, u)
		}
		if a, _ := unitState(t, s.unit); a != "active" {
			t.Fatalf("%s is %s", s.unit, a)
		}
	}
	drop := readFile(t, "/etc/systemd/system/"+ctlServiceUnit+".d/airctl-gateway.conf")
	if !strings.Contains(drop, "Sockets=airctl-http.socket airctl-https.socket\n") || !strings.Contains(drop, "KillMode=control-group\n") ||
		!strings.Contains(drop, "Wants=airctl-http.socket airctl-https.socket\n") {
		t.Fatalf("CTL unit drop-in:\n%s", drop)
	}
	st := gatewayRunning(t)
	if !strings.HasPrefix(st.Sandbox, "landlock ABI ") {
		t.Fatalf("gateway status %+v", st)
	}
	ctl := mainPID(t, ctlServiceUnit)
	if pp := procField(st.PID, "PPid"); pp != strconv.Itoa(int(ctl)) {
		t.Fatalf("the gateway %d has parent %s, the control service is %d", st.PID, pp, ctl)
	}
	uid := strings.TrimSpace(must("id", "-u", linkUser))
	if f := strings.Fields(procField(st.PID, "Uid")); len(f) == 0 || f[0] != uid {
		t.Fatalf("the gateway runs as uid %v, the control service's account is %s", f, uid)
	}
	if nnp := procField(st.PID, "NoNewPrivs"); nnp != "1" {
		t.Fatalf("the gateway's NoNewPrivs is %q", nnp)
	}
	admin := filepath.Join(gwGenDir(st.Generation), "admin.sock")
	if mode, owner := stat(t, admin); mode.Perm() != 0o600 || !strings.HasPrefix(owner, linkUser+":") {
		t.Fatalf("management socket %v %s", mode, owner)
	}
	start := readFile(t, filepath.Join(gwGenDir(st.Generation), "caddyfile"))
	if !strings.Contains(start, "admin unix/"+admin+"|0600") || !strings.Contains(start, "persist_config off") || strings.Contains(start, "reverse_proxy") {
		t.Fatalf("startup configuration:\n%s", start)
	}
}

func TestG_GatewayApplyLoadsThroughCaddyAdmin(t *testing.T) {
	deny(t, api.CodeDenied, "alice", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
	conf := caddyConf(t)
	if !strings.Contains(conf, "acc.example.org") {
		t.Fatalf("caddy runs:\n%s", conf)
	}
	// Caddy refuses the load: apply fails and the gateway runs what last
	// passed again
	ok(t, "adm1", "gateway", "site", "set", "acc", "--host", "acc.example.org", "--host", fakecaddy.LoadRefusedHost, "--route", "/=console", "--yes")
	deny(t, api.CodeServiceFailed, "adm1", "gateway", "apply", "--yes")
	if caddyConf(t) != conf {
		t.Fatal("the gateway does not run what last passed after a failed load")
	}
	ok(t, "adm1", "gateway", "site", "delete", "acc", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
}
