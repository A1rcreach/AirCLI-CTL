package backup

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dnotify "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// P1 #10: pendingKeys TTL expiry (15m) and capacity cap (16).
func TestPendingRecoveryKeysTTLExpiryAndCapacityEviction(t *testing.T) {
	t.Parallel()
	repo := backupkit.NewSQLiteStore(t)
	clk := hostfake.NewClock(time.Unix(10000, 0))
	mod := &Module{Store: repo, Clock: clk, IDs: ids.Random{Clock: clk}, RecCodec: fakeRecCodec{}}

	callInit := func() api.BackupRecoveryKeyInitResult {
		res, err := mod.recovery().init(module.TypedCall[api.BackupRecoveryKeyInitParams]{
			Call: &module.Call{
				Ctx:    context.Background(),
				Caller: module.Caller{User: "admin"},
			},
			Params: &api.BackupRecoveryKeyInitParams{Format: "bech32"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return res.(api.BackupRecoveryKeyInitResult)
	}

	first := callInit()
	for i := 0; i < maxPendingKeys+4; i++ {
		clk.Advance(time.Second)
		callInit()
	}
	nPending, hasFirst := mod.pending.countAndHas(first.PendingID)
	if nPending > maxPendingKeys {
		t.Fatalf("pendingKeys exceeded cap: %d > %d", nPending, maxPendingKeys)
	}
	if hasFirst {
		t.Fatal("expected oldest pending key to be evicted")
	}

	// TTL expiry test.
	fresh := callInit()
	clk.Advance(pendingKeyTTL + time.Second)
	if _, err := mod.recovery().confirm(module.TypedCall[api.BackupRecoveryKeyConfirmParams]{Call: &module.Call{
		Ctx:    context.Background(),
		Caller: module.Caller{User: "admin"},
	},
		Params: &api.BackupRecoveryKeyConfirmParams{
			PendingID: fresh.PendingID,
			Code:      fresh.Fingerprint[len(fresh.Fingerprint)-8:],
		},
	}); err == nil {
		t.Fatal("expected expired pending recovery key to be rejected")
	}
}

// P2 #11 & #12: targetUpdate validates replaced secret & resets probe_state; policyUpdate resets chain_head_sha256 on TargetID switch.
func TestTargetUpdateAndPolicyUpdateInvariants(t *testing.T) {
	t.Parallel()
	repo := backupkit.NewSQLiteStore(t)
	clk := hostfake.NewClock(time.Unix(20000, 0))
	mod := &Module{Store: repo, Sealer: &hostfake.Sealer{}, Clock: clk, IDs: ids.Random{Clock: clk}}

	probedAt := int64(19999)
	t1Cfg := `{"endpoint":"https://s3.example.com","bucket":"b1","region":"us-east-1","prefix":"","addressing":"path"}`
	repo.MustInsertTarget(t, dbackup.Target{
		ID: "t1", Name: "s3-1", Kind: dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","bucket":"b1","region":"us-east-1","prefix":"","addressing":"path"}`,
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
		ProbeState:        dbackup.ProbePassed,
		ProbeDetail:       "ok",
		ProbedAt:          &probedAt,
	})
	repo.MustInsertTarget(t, dbackup.Target{
		ID: "t2", Name: "fs-2", Kind: dbackup.TargetFilesystem,
		ConfigJSON:        `{"path":"/tmp/b2","prefix":""}`,
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
		ProbeState:        dbackup.ProbePassed,
	})

	// Invalid S3 secret on replace must be rejected.
	if _, err := mod.targets().update(module.TypedCall[api.BackupTargetUpdateParams]{Call: &module.Call{
		Ctx: context.Background(),
	},
		Params: &api.BackupTargetUpdateParams{
			ID: "t1", Name: "s3-1", Config: json.RawMessage(t1Cfg),
			SecretAction: "replace", Secret: json.RawMessage(`{"access_key_id":""}`),
			TransferMode: "hub_relay", NetworkScope: "public", ConditionalCreate: "required",
			RetentionLock: json.RawMessage(`{"mode":"none"}`), Enabled: ptrOf(true),
		},
	}); err == nil {
		t.Fatal("expected invalid S3 secret to be rejected on replace")
	}

	// Valid config/secret change must reset probe_state to unprobed.
	updRes, err := mod.targets().update(module.TypedCall[api.BackupTargetUpdateParams]{Call: &module.Call{
		Ctx: context.Background(),
	}, Params: &api.BackupTargetUpdateParams{
		ID: "t1", Name: "s3-1", Config: json.RawMessage(`{"endpoint":"https://s3.example.com","bucket":"b2","region":"us-east-1","prefix":"","addressing":"path"}`),
		SecretAction: "replace", Secret: json.RawMessage(`{"access_key_id":"AKIA2","secret_access_key":"SEC2"}`),
		TransferMode: "hub_relay", NetworkScope: "public", ConditionalCreate: "required",
		RetentionLock: json.RawMessage(`{"mode":"none"}`), Enabled: ptrOf(true),
	},
	})
	if err != nil {
		t.Fatal(err)
	}
	if updRes.(api.BackupTargetInfo).ProbeState != string(dbackup.ProbeUnprobed) {
		t.Fatalf("expected probe_state reset to unprobed, got %s", updRes.(api.BackupTargetInfo).ProbeState)
	}

	// P2 #12: policyUpdate switching TargetID resets ChainHeadSHA256.
	p1Ret := `{"keep_last":3,"hourly":0,"daily":0,"weekly":0,"monthly":0,"yearly":0,"max_age_days":0,"min_keep":1}`
	repo.MustInsertPolicy(t, dbackup.Policy{
		ID: "p1", Name: "hub-p", SourceKind: dbackup.SourceHubControl, SourceSpecJSON: `{}`,
		TargetID: "t1", ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON:    `{"keep_last":3,"hourly":0,"daily":0,"weekly":0,"monthly":0,"yearly":0,"max_age_days":0,"min_keep":1}`,
		RestoreDrillDays: 30, FailureAlertThreshold: 3, Enabled: false,
		ChainHeadSHA256: strings.Repeat("e", 64),
	})
	enFalse, drill, thresh := false, 30, 3
	if _, err := mod.policies().update(module.TypedCall[api.BackupPolicyUpdateParams]{Call: &module.Call{
		Ctx: context.Background(),
	}, Params: &api.BackupPolicyUpdateParams{
		ID: "p1", Name: "hub-p", SourceSpec: json.RawMessage(`{}`), TargetID: "t2",
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: "skip",
		Retention:        json.RawMessage(p1Ret),
		RestoreDrillDays: &drill, FailureAlertThreshold: &thresh, Enabled: &enFalse,
	},
	}); err != nil {
		t.Fatal(err)
	}
	if got := repo.MustGetPolicy(t, "p1").ChainHeadSHA256; got != "" {
		t.Fatalf("expected ChainHeadSHA256 reset on target switch, got %q", got)
	}
}

func TestTargetAlertLifecycleAndProbeGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Unix(1766700000, 0))
	repo := backupkit.NewSQLiteStore(t)
	notif := &recordingNotifier{}
	bs := &failingProbeBlobStore{richBlobStore: newRichBlobStore(), probeErr: errors.New("connection refused")}

	m := &Module{
		Store:    repo,
		Clock:    clk,
		IDs:      ids.Random{Clock: clk},
		Blobs:    bs,
		Notifier: notif,
		sched:    schedulerState{lcState: stateActive},
	}

	tg1 := dbackup.Target{
		ID: "tg-1", Name: "t1", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp/t1"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	tg2 := dbackup.Target{
		ID: "tg-2", Name: "t2", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp/t2"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	}
	repo.MustInsertTarget(t, tg1)
	repo.MustInsertTarget(t, tg2)

	// 1. targetProbe on tg-1 with NO enabled bound policies -> MUST NOT emit backup.target.unreachable.
	if _, err := m.targets().probe(module.TypedCall[api.BackupIDParams]{Call: &module.Call{Ctx: ctx}, Params: &api.BackupIDParams{ID: "tg-1"}}); err != nil {
		t.Fatalf("targetProbe unbound: %v", err)
	}
	for _, s := range notif.snapshot() {
		if s.Topic == api.TopicBackupTargetUnreachable && s.State == dnotify.StateFiring {
			t.Fatalf("unexpected firing target.unreachable for unbound target: %+v", s)
		}
	}

	// Bind an enabled policy to tg-1 (and set active recovery key for policyUpdate prereq).
	repo.MustInsertRecoveryKey(t, dbackup.RecoveryKey{
		ID: "rk-1", Fingerprint: "fp-1", PubX25519: make([]byte, 32), Active: true, CreatedAt: clk.Now().Unix(),
	})
	pol := dbackup.Policy{
		ID: "p-1", Name: "pol", SourceKind: dbackup.SourceHubControl, TargetID: "tg-1",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":2,"min_keep":1}`, RestoreDrillDays: 0, FailureAlertThreshold: 1, Enabled: true,
	}
	repo.MustInsertPolicy(t, pol)

	// 2. targetProbe on tg-1 with enabled bound policy -> emits backup.target.unreachable.
	if _, err := m.targets().probe(module.TypedCall[api.BackupIDParams]{Call: &module.Call{Ctx: ctx}, Params: &api.BackupIDParams{ID: "tg-1"}}); err != nil {
		t.Fatalf("targetProbe bound: %v", err)
	}
	fired := false
	for _, s := range notif.snapshot() {
		if s.Topic == api.TopicBackupTargetUnreachable && s.State == dnotify.StateFiring && s.DedupeKey == backupTargetUnreachableKey("tg-1") {
			fired = true
		}
	}
	if !fired {
		t.Fatal("expected backup.target.unreachable firing alert for target with enabled policy")
	}

	// 3. Switch policy target from tg-1 to tg-2 -> old target tg-1 has no enabled policies -> resolves tg-1 alerts.
	enabledTrue := true
	drillZero := 0
	threshOne := 1
	if _, err := m.policies().update(module.TypedCall[api.BackupPolicyUpdateParams]{Call: &module.Call{
		Ctx: ctx,
	}, Params: &api.BackupPolicyUpdateParams{
		ID: "p-1", Name: "pol", SourceSpec: json.RawMessage(`{}`), TargetID: "tg-2",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: string(dbackup.MisfireSkip),
		Retention:        json.RawMessage(`{"keep_last":2,"min_keep":1}`),
		RestoreDrillDays: &drillZero, FailureAlertThreshold: &threshOne, Enabled: &enabledTrue,
	},
	}); err != nil {
		t.Fatalf("policyUpdate switch target: %v", err)
	}
	resolvedOld := false
	for _, s := range notif.snapshot() {
		if s.State == dnotify.StateResolved && s.DedupeKey == backupTargetUnreachableKey("tg-1") {
			resolvedOld = true
		}
	}
	if !resolvedOld {
		t.Fatal("expected old target tg-1 alert resolved after policy switched to tg-2")
	}

	// 4. Disable tg-2 via targetUpdate -> resolves both tg-2 and bound policy p-1 alerts.
	beforeCount := len(notif.snapshot())
	enabledFalse := false
	if _, err := m.targets().update(module.TypedCall[api.BackupTargetUpdateParams]{Call: &module.Call{
		Ctx: ctx,
	}, Params: &api.BackupTargetUpdateParams{
		ID: "tg-2", Name: "t2", Config: json.RawMessage(`{"path":"/tmp/t2"}`),
		TransferMode: string(dbackup.TransferHubRelay), NetworkScope: string(dbackup.NetworkPublic),
		ConditionalCreate: string(dbackup.ConditionalRequired), RetentionLock: json.RawMessage(`{"mode":"none"}`),
		SecretAction: "keep", Enabled: &enabledFalse,
	},
	}); err != nil {
		t.Fatalf("targetUpdate disable tg-2: %v", err)
	}
	afterDisable := notif.snapshot()[beforeCount:]
	resolvedKeys := map[string]bool{}
	for _, s := range afterDisable {
		if s.State == dnotify.StateResolved {
			resolvedKeys[s.DedupeKey] = true
		}
	}
	for _, want := range []string{
		backupTargetUnreachableKey("tg-2"),
		backupGCFailedKey("tg-2"),
		backupRunFailedKey("p-1"),
		backupVerifyFailedKey("p-1"),
	} {
		if !resolvedKeys[want] {
			t.Fatalf("expected alert %q resolved when disabling tg-2, got %+v", want, resolvedKeys)
		}
	}

	// 5. Delete tg-1 via targetDelete -> resolves tg-1 target-level alerts.
	beforeDel := len(notif.snapshot())
	if _, err := m.targets().delete(module.TypedCall[api.BackupIDParams]{Call: &module.Call{Ctx: ctx}, Params: &api.BackupIDParams{ID: "tg-1"}}); err != nil {
		t.Fatalf("targetDelete tg-1: %v", err)
	}
	afterDel := notif.snapshot()[beforeDel:]
	delResolved := map[string]bool{}
	for _, s := range afterDel {
		if s.State == dnotify.StateResolved {
			delResolved[s.DedupeKey] = true
		}
	}
	if !delResolved[backupTargetUnreachableKey("tg-1")] || !delResolved[backupGCFailedKey("tg-1")] {
		t.Fatalf("expected tg-1 alerts resolved on targetDelete, got %+v", delResolved)
	}
}

func TestDormantZeroNoiseAndDisableResolvesAlerts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := hostfake.NewClock(time.Unix(1766600000, 0))
	repo := backupkit.NewSQLiteStore(t)
	notif := &recordingNotifier{}
	m := &Module{
		Store:    repo,
		Clock:    clk,
		IDs:      ids.Random{Clock: clk},
		Notifier: notif,
	}

	if err := m.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer m.Stop()
	if m.GoroutineActive() {
		t.Fatal("expected 0 goroutines when Dormant")
	}
	if ms := m.BackupMetrics(ctx); ms.Active {
		t.Fatalf("expected dormant BackupMetrics.Active=false, got %+v", ms)
	}

	disabledPol := dbackup.Policy{ID: "p-off", Name: "off", TargetID: "tg-1", Enabled: false, FailureAlertThreshold: 1}
	disabledTg := dbackup.Target{ID: "tg-1", Name: "t1", Enabled: false}
	m.emitRunFailed(ctx, disabledPol, disabledTg, 3, "target_unavailable", "down")
	if len(notif.snapshot()) != 0 {
		t.Fatalf("expected 0 alerts emitted while disabled/dormant, got %+v", notif.snapshot())
	}

	repo.MustInsertTarget(t, dbackup.Target{
		ID: "tg-on", Name: "t-on", Kind: dbackup.TargetFilesystem, ConfigJSON: `{"path":"/tmp"}`,
		TransferMode: dbackup.TransferHubRelay, NetworkScope: dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired, RetentionLockJSON: `{"mode":"none"}`,
		Enabled: true,
	})
	repo.MustInsertPolicy(t, dbackup.Policy{
		ID: "p-on", Name: "on", SourceKind: dbackup.SourceHubControl, TargetID: "tg-on",
		ScheduleExpr: "0 2 * * *", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, FailureAlertThreshold: 1, Enabled: true,
	})
	if _, err := m.policies().disable(module.TypedCall[api.BackupIDParams]{Call: &module.Call{Ctx: ctx}, Params: &api.BackupIDParams{ID: "p-on"}}); err != nil {
		t.Fatalf("setPolicyEnabled(false): %v", err)
	}
	resolvedTopics := map[string]bool{}
	for _, sig := range notif.snapshot() {
		if sig.State == dnotify.StateResolved {
			resolvedTopics[sig.DedupeKey] = true
		}
	}
	for _, want := range []string{
		backupRunFailedKey("p-on"),
		backupRunConsecutiveKey("p-on"),
		backupVerifyFailedKey("p-on"),
		backupMisfireSkippedKey("p-on"),
		backupRestoreDrillOverdueKey("p-on"),
		backupRetentionBlockedKey("p-on"),
	} {
		if !resolvedTopics[want] {
			t.Fatalf("expected resolve signal for %q on policy disable", want)
		}
	}
	_ = module.Call{}
}
