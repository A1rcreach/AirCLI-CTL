package backup

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func canonCall() *module.Call {
	return &module.Call{Ctx: context.Background(), Caller: module.Caller{User: "admin"}}
}

// I-14: targets and policies persist the canonical JSON encoding, so fields the
// client omitted (prefix, retention buckets) are read back explicitly.
func TestCreateAndUpdatePersistCanonicalBackupJSON(t *testing.T) {
	t.Parallel()
	repo := backupkit.NewSQLiteStore(t)
	clk := hostfake.NewClock(time.Unix(30000, 0))
	mod := &Module{Store: repo, Sealer: &hostfake.Sealer{}, Clock: clk, IDs: ids.Random{Clock: clk}}

	res, err := mod.targets().create(module.TypedCall[api.BackupTargetCreateParams]{Call: canonCall(), Params: &api.BackupTargetCreateParams{
		Name: "fs-min", Kind: "filesystem", Config: json.RawMessage(`{"path":"/tmp/x"}`),
		TransferMode: "hub_relay", NetworkScope: "public", ConditionalCreate: "required",
		RetentionLock: json.RawMessage(`{ "mode" : "none" }`), Enabled: ptrOf(true),
	}})
	if err != nil {
		t.Fatalf("create filesystem target: %v", err)
	}
	fsID := res.(api.BackupTargetInfo).ID
	const wantFS = `{"path":"/tmp/x","prefix":""}`
	if got := repo.MustGetTarget(t, fsID).ConfigJSON; got != wantFS {
		t.Fatalf("stored filesystem config = %s, want %s", got, wantFS)
	}
	if got := string(res.(api.BackupTargetInfo).Config); got != wantFS {
		t.Fatalf("returned filesystem config = %s, want %s", got, wantFS)
	}
	if got := repo.MustGetTarget(t, fsID).RetentionLockJSON; got != `{"mode":"none"}` {
		t.Fatalf("stored retention lock = %s", got)
	}

	// SFTP: omitted prefix is stored explicitly and host_key_pins survives intact.
	sres, err := mod.targets().create(module.TypedCall[api.BackupTargetCreateParams]{Call: canonCall(), Params: &api.BackupTargetCreateParams{
		Name: "sftp-min", Kind: "sftp",
		Config:       json.RawMessage(`{"host":"bk.example.com","port":22,"username":"bk","path":"/srv/bk","host_key_pins":["SHA256:abc"],"auth":"password"}`),
		Secret:       json.RawMessage(`{"auth":"password","password":"pw"}`),
		TransferMode: "hub_relay", NetworkScope: "public", ConditionalCreate: "unsupported",
		RetentionLock: json.RawMessage(`{"mode":"none"}`), Enabled: ptrOf(true),
	}})
	if err != nil {
		t.Fatalf("create sftp target: %v", err)
	}
	sftpID := sres.(api.BackupTargetInfo).ID
	const wantSFTP = `{"host":"bk.example.com","port":22,"username":"bk","path":"/srv/bk","prefix":"","host_key_pins":["SHA256:abc"],"auth":"password"}`
	if got := repo.MustGetTarget(t, sftpID).ConfigJSON; got != wantSFTP {
		t.Fatalf("stored sftp config = %s, want %s", got, wantSFTP)
	}

	// Update with the minimal spelling stores the canonical form again, and a
	// semantically identical re-send does not reset a passed probe.
	probed := clk.Now().Unix()
	if err := repo.Write(context.Background(), func(r port.BackupRepo) error {
		return r.UpdateBackupTargetProbe(fsID, dbackup.ProbePassed, "ok", probed)
	}); err != nil {
		t.Fatal(err)
	}
	ures, err := mod.targets().update(module.TypedCall[api.BackupTargetUpdateParams]{Call: canonCall(), Params: &api.BackupTargetUpdateParams{
		ID: fsID, Name: "fs-min", Config: json.RawMessage(`{"path": "/tmp/x"}`), SecretAction: "keep",
		TransferMode: "hub_relay", NetworkScope: "public", ConditionalCreate: "required",
		RetentionLock: json.RawMessage(`{"mode":"none"}`), Enabled: ptrOf(true),
	}})
	if err != nil {
		t.Fatalf("update filesystem target: %v", err)
	}
	if got := repo.MustGetTarget(t, fsID).ConfigJSON; got != wantFS {
		t.Fatalf("updated filesystem config = %s, want %s", got, wantFS)
	}
	if got := ures.(api.BackupTargetInfo).ProbeState; got != string(dbackup.ProbePassed) {
		t.Fatalf("identical config spelled differently must not reprobe, probe_state = %s", got)
	}

	// Policy: minimal retention.
	en, drill, thresh := false, 30, 3
	pres, err := mod.policies().create(module.TypedCall[api.BackupPolicyCreateParams]{Call: canonCall(), Params: &api.BackupPolicyCreateParams{
		Name: "p-min", SourceKind: "hub_control", SourceSpec: json.RawMessage(`{ }`), TargetID: fsID,
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: "skip",
		Retention:        json.RawMessage(`{"keep_last":7,"min_keep":1}`),
		RestoreDrillDays: &drill, FailureAlertThreshold: &thresh, Enabled: &en,
	}})
	if err != nil {
		t.Fatalf("create policy: %v", err)
	}
	polID := pres.(api.BackupPolicyInfo).ID
	const wantRet = `{"keep_last":7,"hourly":0,"daily":0,"weekly":0,"monthly":0,"yearly":0,"max_age_days":0,"min_keep":1}`
	if got := repo.MustGetPolicy(t, polID).RetentionJSON; got != wantRet {
		t.Fatalf("stored retention = %s, want %s", got, wantRet)
	}
	if got := string(pres.(api.BackupPolicyInfo).Retention); got != wantRet {
		t.Fatalf("returned retention = %s, want %s", got, wantRet)
	}
	if got := repo.MustGetPolicy(t, polID).SourceSpecJSON; got != `{}` {
		t.Fatalf("stored source_spec = %s, want {}", got)
	}

	if _, err := mod.policies().update(module.TypedCall[api.BackupPolicyUpdateParams]{Call: canonCall(), Params: &api.BackupPolicyUpdateParams{
		ID: polID, Name: "p-min", SourceSpec: json.RawMessage(`{}`), TargetID: fsID,
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: "skip",
		Retention:        json.RawMessage(`{"min_keep":2,"keep_last":9}`),
		RestoreDrillDays: &drill, FailureAlertThreshold: &thresh, Enabled: &en,
	}}); err != nil {
		t.Fatalf("update policy: %v", err)
	}
	const wantRet2 = `{"keep_last":9,"hourly":0,"daily":0,"weekly":0,"monthly":0,"yearly":0,"max_age_days":0,"min_keep":2}`
	if got := repo.MustGetPolicy(t, polID).RetentionJSON; got != wantRet2 {
		t.Fatalf("updated retention = %s, want %s", got, wantRet2)
	}
}
