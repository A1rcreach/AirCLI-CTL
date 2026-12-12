//go:build harness

package acceptance

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// TestPLAN_SshdSetEndToEnd: a business operation of the CTL service
// (sshd set) goes out as a plan — the drop-in really changes, the
// authorization audit holds its intent and ok result, and the daemon's
// execution audit holds the plan.apply the CTL service's link sent.
func TestPLAN_SshdSetEndToEnd(t *testing.T) {
	// ssh is masked in the harness: a placeholder with ExecReload= stands
	// in for it (config ssh_unit), so the reload is observable over D-Bus.
	ctx := context.Background()
	if err := os.WriteFile("/etc/systemd/system/"+sshUnit, []byte("[Service]\nExecStart=/bin/sleep infinity\nExecReload=/bin/true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m := units(t)
	if err := m.DaemonReload(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(ctx, sshUnit); err != nil {
		t.Fatal(err)
	}
	before, err := m.Status(ctx, sshUnit)
	if err != nil || before.ActiveState != "active" {
		t.Fatalf("%s: %+v %v", sshUnit, before, err)
	}
	var head int64
	for _, a := range decode[[]api.AuditRecord](t, ok(t, "adm1", "audit", "exec", "list", "-n", "1")) {
		head = a.Seq
	}
	ok(t, "adm1", "sshd", "set", "ClientAliveCountMax", "4", "--yes")
	if drop := readFile(t, "/etc/ssh/sshd_config.d/10-airctl.conf"); !strings.Contains(drop, "ClientAliveCountMax 4") {
		t.Fatalf("drop-in: %q", drop)
	}
	after, err := m.Status(ctx, sshUnit)
	if err != nil || after.ReloadedUsec <= before.ReloadedUsec || after.MainPID != before.MainPID {
		t.Fatalf("ssh not reloaded: last reload %d -> %d, pid %d -> %d (%v)", before.ReloadedUsec, after.ReloadedUsec, before.MainPID, after.MainPID, err)
	}
	req, okResult := "", false
	recs := decode[[]api.DecisionRecord](t, ok(t, "adm1", "audit", "authz", "list", "-n", "200"))
	for _, r := range recs {
		if r.Op == "sshd.set" && r.User == "adm1" && r.Phase == "intent" && r.Decision == "allow" {
			req = r.RequestID
		}
	}
	for _, r := range recs {
		if req != "" && r.RequestID == req && r.Phase == "result" && r.Outcome == "ok" {
			okResult = true
		}
	}
	if req == "" || !okResult {
		t.Fatalf("authorization audit: intent %q, ok result %v", req, okResult)
	}
	applied := false
	for _, a := range decode[[]api.AuditRecord](t, ok(t, "adm1", "audit", "exec", "list", "-n", "200")) {
		if a.Seq > head && a.Op == "plan.apply" && a.Outcome == "ok" && a.Rule == "builtin:ctl-link" && a.OpID != "" {
			applied = true
		}
	}
	if !applied {
		t.Fatal("execution audit: no plan.apply from the CTL service's link")
	}
}

// sshUnit stands in for the ssh service (config ssh_unit).
const sshUnit = "sshacc.service"
