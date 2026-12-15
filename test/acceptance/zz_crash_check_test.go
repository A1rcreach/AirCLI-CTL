//go:build harness

package acceptance

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// deadDropIn turns an installed drop-in into one whose unit exits at once
// (oneshot /usr/bin/true, no restart): a start or restart job succeeds but
// the unit is not running afterwards.
func deadDropIn(cur string) string {
	var out []string
	for _, l := range strings.Split(cur, "\n") {
		switch {
		case strings.HasPrefix(l, "Type="):
			l = "Type=oneshot"
		case strings.HasPrefix(l, "Restart="):
			l = "Restart=no"
		case strings.HasPrefix(l, "ExecStart=") && l != "ExecStart=":
			l = "ExecStart=\"/usr/bin/true\""
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// A start or restart that leaves its unit not running fails the plan and
// the whole plan rolls back, the drop-in written before it included. The
// host agent dies before the steps (planned, prepared) or the running check
// fails them; the applied point is never reached.
func TestCR_PlanStartCheckRollsBack(t *testing.T) {
	must(filepath.Join(binDir, "airctl-crash"), "admin", "install")
	waitDaemon(t)
	ctx := context.Background()
	m := units(t)
	const unit, file = "crfail.service", "/etc/systemd/system/crfail.service.d/50-airctl.conf"
	up := func() {
		_ = m.ResetFailed(ctx, unit)
		q("service", "create", "crfail", "--kind", "server", "--exec", "/usr/bin/sleep", "--exec", "infinity")
		q("service", "install", "crfail")
		if a, _ := unitState(t, unit); a != "active" {
			q("service", "start", "crfail")
		}
	}
	defer func() {
		q("service", "uninstall", "crfail")
		q("service", "delete", "crfail")
		_ = m.ResetFailed(ctx, unit)
	}()
	for _, intent := range []api.Intent{api.IntentServiceStart, api.IntentServiceRestart} {
		for _, state := range []string{"planned", "prepared", "applied"} {
			t.Run(string(intent)+"/"+state, func(t *testing.T) {
				up()
				if intent == api.IntentServiceStart {
					q("service", "stop", "crfail")
				}
				before := readFile(t, file)
				b, _ := json.Marshal(api.UnitDropin{Content: deadDropIn(before)})
				frame := rawPlan(state, "crfail",
					api.Step{Intent: api.IntentUnitDropinApply, Target: unit, Payload: b, Expect: fileDigest(file)},
					api.Step{Intent: intent, Target: "crfail"})
				if err := os.WriteFile(crashFile, []byte(string(api.OpPlanApply)+":"+state), 0o644); err != nil {
					t.Fatal(err)
				}
				out, _ := sh("env", "AIRCTL_ACCEPT_RAW="+frame, helper)
				crashed := !exists(crashFile)
				_ = os.Remove(crashFile)
				switch {
				case state != "applied" && !crashed:
					t.Fatalf("the host agent did not die at %s: %s", state, out)
				case state == "applied" && crashed:
					t.Fatal("a plan whose unit is not running reached applied")
				case !crashed && strings.Contains(out, `"ok":true`):
					t.Fatalf("a plan whose unit is not running succeeded: %s", out)
				}
				if crashed {
					waitDaemon(t)
				}
				if st := lastOpState(t, api.OpPlanApply); st != "rolled_back" {
					t.Fatalf("plan %s, want rolled_back", st)
				}
				if got := readFile(t, file); got != before {
					t.Fatalf("drop-in not restored: %q", got)
				}
				a, _ := unitState(t, unit)
				switch {
				case intent == api.IntentServiceStart && a == "active":
					t.Fatalf("the rolled-back start left %s active", unit)
				case intent == api.IntentServiceRestart && crashed && a != "active":
					t.Fatalf("nothing ran but %s is %s", unit, a)
				}
				var h api.HealthResult
				for i := 0; i < 50; i++ {
					if h = decode[api.HealthResult](t, ok(t, "adm1", "health")); h.Unfinished == 0 {
						break
					}
					time.Sleep(200 * time.Millisecond)
				}
				if h.Unfinished != 0 || h.AuditChain != "ok" {
					t.Fatalf("%+v", h)
				}
			})
		}
	}
}
