//go:build harness

package acceptance

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// gwSite sets and applies a console site for host, and returns a cleanup
// that deletes it again.
func gwSite(t *testing.T, name, host string) func() {
	t.Helper()
	ok(t, "adm1", "gateway", "site", "set", name, "--host", host, "--route", "/=console", "--yes")
	ok(t, "adm1", "gateway", "apply", "--yes")
	return func() {
		ok(t, "adm1", "gateway", "site", "delete", name, "--yes")
		ok(t, "adm1", "gateway", "apply", "--yes")
	}
}

// gwServesHost waits up to 20 s for the running generation to run a
// configuration naming host.
func gwServesHost(t *testing.T, host string) {
	t.Helper()
	for i := 0; !strings.Contains(caddyConfOK(), host); i++ {
		if i == 200 {
			t.Fatalf("the gateway does not run the applied site %s", host)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// gone waits up to 10 s for process pid to be gone.
func gone(t *testing.T, pid int) {
	t.Helper()
	for i := 0; ; i++ {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); os.IsNotExist(err) {
			return
		}
		if i == 100 {
			t.Fatalf("process %d is still there", pid)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// G-CRASH: the gateway's process dies (SIGKILL to its exact PID): the
// supervisor reports it (gateway.process_exited), starts the next
// generation after its backoff, and the placement loop loads what last
// passed into it without an apply.
func TestG_GatewayCrashRestarts(t *testing.T) {
	const host = "gwcrash.example.org"
	defer gwSite(t, "gwcrash", host)()
	gwServesHost(t, host)
	before := gatewayRunning(t)
	exited := eventCount(t, api.EventGatewayProcessExited, "gateway")
	started := eventCount(t, api.EventGatewayProcessStarted, "gateway")
	if err := syscall.Kill(before.PID, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	gone(t, before.PID)
	after := gatewayRunningWhere(t, "next generation", func(st api.GatewayStatusResult) bool { return st.Generation > before.Generation })
	if after.PID == before.PID || after.LastExit == "" || after.Restarts < 1 {
		t.Fatalf("after the crash %+v (before %+v)", after, before)
	}
	gwServesHost(t, host)
	if n := eventCount(t, api.EventGatewayProcessExited, "gateway"); n != exited+1 {
		t.Fatalf("%d gateway.process_exited events, want %d", n, exited+1)
	}
	if n := eventCount(t, api.EventGatewayProcessStarted, "gateway"); n < started+1 {
		t.Fatalf("%d gateway.process_started events, want at least %d", n, started+1)
	}
	if exists(gwGenDir(before.Generation)) {
		t.Errorf("the ended generation's directory %s is left", gwGenDir(before.Generation))
	}
}

// G-CTL-RESTART: the control service restarts (every in-flight connection
// is cut): the gateway child ends with it (KillMode=control-group, its
// parent-death signal), the public sockets stay bound by systemd, the
// new control service starts generation 1 again from an emptied directory
// and loads what last passed into it.
func TestG_GatewayFollowsCTLRestart(t *testing.T) {
	const host = "gwctl.example.org"
	defer gwSite(t, "gwctl", host)()
	gwServesHost(t, host)
	before := gatewayRunning(t)
	restartCTLService()
	gone(t, before.PID)
	after := gatewayRunningWhere(t, "generation of the new control service", func(st api.GatewayStatusResult) bool { return st.PID != before.PID })
	if after.Generation != 1 {
		t.Fatalf("the new control service runs generation %d", after.Generation)
	}
	if pp := procField(after.PID, "PPid"); pp != strconv.Itoa(int(mainPID(t, ctlServiceUnit))) {
		t.Fatalf("the new gateway's parent is %s", pp)
	}
	for _, u := range []string{"airctl-http.socket", "airctl-https.socket"} {
		if a, _ := unitState(t, u); a != "active" {
			t.Fatalf("%s is %s after the control service's restart", u, a)
		}
	}
	gwServesHost(t, host)
	l, err := os.ReadDir(gwDir)
	if err != nil || len(l) != 1 || l[0].Name() != "gen-1" {
		t.Fatalf("generations' directory %v %v", l, err)
	}
}
