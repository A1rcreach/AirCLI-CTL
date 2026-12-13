//go:build harness

package acceptance

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// TestPLAN_SshdSetEndToEnd: a business operation of the CTL service
// (sshd set) goes out as a plan — the drop-in really changes, the
// authorization audit holds its intent and ok result, and the daemon's
// execution audit holds the plan.apply the CTL service's link sent, and
// the owned ledger records the fragment.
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
	req, okResult, execSeq := "", false, int64(0)
	recs := decode[[]api.DecisionRecord](t, ok(t, "adm1", "audit", "authz", "list", "-n", "200"))
	for _, r := range recs {
		if r.Op == "sshd.set" && r.User == "adm1" && r.Phase == "intent" && r.Decision == "allow" {
			req = r.RequestID
		}
	}
	for _, r := range recs {
		if req != "" && r.RequestID == req && r.Phase == "result" && r.Outcome == "ok" {
			okResult, execSeq = true, r.ExecSeq
		}
	}
	if req == "" || !okResult {
		t.Fatalf("authorization audit: intent %q, ok result %v", req, okResult)
	}
	applied := false
	for _, a := range decode[[]api.AuditRecord](t, ok(t, "adm1", "audit", "exec", "list", "-n", "200")) {
		if a.Seq > head && a.Op == "plan.apply" && a.Outcome == "ok" && a.Rule == "builtin:ctl-link" && a.OpID != "" {
			applied = true
			// the two audits are tied: the result's exec_seq is this record
			if execSeq != a.Seq {
				t.Fatalf("authorization result exec_seq %d, execution audit seq %d", execSeq, a.Seq)
			}
		}
	}
	if !applied || execSeq <= 0 {
		t.Fatalf("execution audit: no plan.apply from the CTL service's link (exec_seq %d)", execSeq)
	}
	// The daemon's owned ledger holds the fragment with the digest of what
	// is on disk, committed with the plan.
	resp := raw(t, "root", `{"id":"1","op":"state.owned"}`)
	var owned api.OwnedResult
	if !resp.OK || json.Unmarshal(resp.Result, &owned) != nil {
		t.Fatalf("state.owned: %+v", resp)
	}
	want := sha256hex.Sum([]byte(readFile(t, "/etc/ssh/sshd_config.d/10-airctl.conf")))
	found := false
	for _, it := range owned.Items {
		if it.Path == "/etc/ssh/sshd_config.d/10-airctl.conf" && it.Kind == string(machine.KindSshdFragment) && it.Digest == want && it.Drift == "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("owned ledger has no in-sync sshd fragment: %+v", owned.Items)
	}
}

// sshUnit stands in for the ssh service (config ssh_unit).
const sshUnit = "sshacc.service"
