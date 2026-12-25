//go:build harness

package acceptance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// TestCR_CTLBackupCrash kills the control service at ctl.backup:before-commit
// and ctl.backup:after across core backup write operations (target create/delete,
// policy create/delete). Before commit the request settles AIR-INTERRUPTED and
// ctl.db is untouched; after commit the record matches and the request settles
// ok without leaving unfinished state.
func TestCR_CTLBackupCrash(t *testing.T) {
	const (
		targetName = "crbackup-target"
		policyName = "crbackup-policy"
	)
	targetDir := t.TempDir()

	writeSpec := func(name string, v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	targetIDByName := func(t *testing.T, name string) string {
		t.Helper()
		res := decode[api.BackupTargetListResult](t, ok(t, "adm1", "backup", "target", "list"))
		for _, tg := range res.Targets {
			if tg.Name == name {
				return tg.ID
			}
		}
		return ""
	}

	policyIDByName := func(t *testing.T, name string) string {
		t.Helper()
		res := decode[api.BackupPolicyListResult](t, ok(t, "adm1", "backup", "policy", "list"))
		for _, pol := range res.Policies {
			if pol.Name == name {
				return pol.ID
			}
		}
		return ""
	}

	targetSpec := writeSpec("target.json", api.BackupTargetCreateParams{
		Name:              targetName,
		Kind:              "filesystem",
		Config:            json.RawMessage(`{"path":"` + targetDir + `","prefix":"cr"}`),
		TransferMode:      "hub_relay",
		NetworkScope:      "public",
		ConditionalCreate: "required",
		RetentionLock:     json.RawMessage(`{"mode":"none"}`),
		Enabled:           ptrOf(false),
	})

	enFalse := false
	drill := 30
	thresh := 1
	policySpecFor := func(tgID string) string {
		return writeSpec("policy-"+tgID+".json", api.BackupPolicyCreateParams{
			Name:                  policyName,
			SourceKind:            "hub_control",
			SourceSpec:            json.RawMessage(`{}`),
			TargetID:              tgID,
			ScheduleExpr:          "@daily",
			Timezone:              "UTC",
			MisfirePolicy:         "skip",
			Retention:             json.RawMessage(`{"keep_last":3,"min_keep":1}`),
			RestoreDrillDays:      &drill,
			FailureAlertThreshold: &thresh,
			Enabled:               &enFalse,
		})
	}

	withCrashCTL(t, func() {
		defer func() {
			if id := policyIDByName(t, policyName); id != "" {
				q("backup", "policy", "delete", id)
			}
			if id := targetIDByName(t, targetName); id != "" {
				q("backup", "target", "delete", id)
			}
		}()

		cases := []struct {
			name   string
			op     api.Op
			prep   func(t *testing.T)
			args   func(t *testing.T) []string
			exists func(t *testing.T) bool
			wantIf bool // expected exists() when point == "after"
		}{
			{
				name: "target_create",
				op:   api.OpBackupTargetCreate,
				prep: func(t *testing.T) {
					if id := targetIDByName(t, targetName); id != "" {
						q("backup", "target", "delete", id)
					}
				},
				args:   func(*testing.T) []string { return []string{"backup", "target", "create", "--file", targetSpec} },
				exists: func(t *testing.T) bool { return targetIDByName(t, targetName) != "" },
				wantIf: true,
			},
			{
				name: "policy_create",
				op:   api.OpBackupPolicyCreate,
				prep: func(t *testing.T) {
					if id := policyIDByName(t, policyName); id != "" {
						q("backup", "policy", "delete", id)
					}
					if targetIDByName(t, targetName) == "" {
						q("backup", "target", "create", "--file", targetSpec)
					}
				},
				args: func(t *testing.T) []string {
					return []string{"backup", "policy", "create", "--file", policySpecFor(targetIDByName(t, targetName))}
				},
				exists: func(t *testing.T) bool { return policyIDByName(t, policyName) != "" },
				wantIf: true,
			},
			{
				name: "policy_delete",
				op:   api.OpBackupPolicyDelete,
				prep: func(t *testing.T) {
					if targetIDByName(t, targetName) == "" {
						q("backup", "target", "create", "--file", targetSpec)
					}
					if policyIDByName(t, policyName) == "" {
						q("backup", "policy", "create", "--file", policySpecFor(targetIDByName(t, targetName)))
					}
				},
				args: func(t *testing.T) []string {
					return []string{"backup", "policy", "delete", policyIDByName(t, policyName)}
				},
				exists: func(t *testing.T) bool { return policyIDByName(t, policyName) != "" },
				wantIf: false,
			},
			{
				name: "target_delete",
				op:   api.OpBackupTargetDelete,
				prep: func(t *testing.T) {
					if id := policyIDByName(t, policyName); id != "" {
						q("backup", "policy", "delete", id)
					}
					if targetIDByName(t, targetName) == "" {
						q("backup", "target", "create", "--file", targetSpec)
					}
				},
				args: func(t *testing.T) []string {
					return []string{"backup", "target", "delete", targetIDByName(t, targetName)}
				},
				exists: func(t *testing.T) bool { return targetIDByName(t, targetName) != "" },
				wantIf: false,
			},
		}

		for _, c := range cases {
			for _, point := range []string{"before-commit", "after"} {
				t.Run(c.name+"/"+point, func(t *testing.T) {
					c.prep(t)
					before := c.exists(t)
					args := c.args(t)
					head := auditHead(t)
					if err := os.WriteFile(crashFile, []byte("ctl.backup:"+point), 0o644); err != nil {
						t.Fatal(err)
					}
					r := as("adm1", append(args, "--yes")...)
					_ = os.Remove(crashFile)
					if r.Code == 0 {
						t.Fatalf("%s succeeded although the control service died at ctl.backup:%s: %s", c.name, point, r)
					}
					ctlRestart(t)
					res := settledResult(t, head, func(d api.DecisionRecord) bool { return d.Op == string(c.op) && d.Account == "adm1" })
					if point == "after" && (res.Outcome != "ok" || res.ExecSeq != 0) || point != "after" && res.Code != string(api.CodeInterrupted) {
						t.Fatalf("settled as %+v", res)
					}
					want := before
					if point == "after" {
						want = c.wantIf
					}
					if got := c.exists(t); got != want {
						t.Fatalf("%s exists=%v after %s, want %v", c.name, got, point, want)
					}
				})
			}
		}
	})
}
