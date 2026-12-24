package e2e_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
)

// TestEntryBackupRunCancelDispatch exercises backup.run.cancel through the real
// dispatch + authorization + confirmation pipeline:
//   - non-admin is denied (AIR-DENIED)
//   - terminal run returns Conflict (AIR-CONFLICT)
//   - active pending/running run marks cancel_requested=1 in SQLite
func TestEntryBackupRunCancelDispatch(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	st := dockerState()
	st.Containers[0].Mounts = append(st.Containers[0].Mounts, fakedocker.Mount{Type: "volume", Name: "data", Destination: "/data", RW: true})
	e := w.StartDocker(st, fakedocker.Options{})
	e.SetData("volume:data", map[string]string{"a.txt": "one"})
	adoptContainer(t, w, "web")

	_, policyID := setupBackupTargetAndPolicy(t, w, t.TempDir(), "web")

	var res api.OpResult
	w.Must("alice", api.OpServiceBackup, api.ServiceBackupParams{Name: "web", PolicyID: policyID}, &res)

	var runs api.BackupRunListResult
	w.Must("alice", api.OpBackupRunList, api.BackupRunListParams{PolicyID: policyID, Limit: 10}, &runs)
	if len(runs.Runs) == 0 {
		t.Fatal("expected at least 1 backup run")
	}
	finishedRunID := runs.Runs[0].ID

	// Non-admin bob must be denied by dispatch/authz.
	if err := w.As("bob", api.OpBackupRunCancel, api.BackupIDParams{ID: finishedRunID}, nil); err == nil || !strings.Contains(err.Error(), "AIR-DENIED") {
		t.Fatalf("bob backup.run.cancel = %v, want AIR-DENIED", err)
	}

	// Admin cancelling an already-finished run must receive AIR-CONFLICT.
	if err := w.As("alice", api.OpBackupRunCancel, api.BackupIDParams{ID: finishedRunID}, nil); err == nil || !strings.Contains(err.Error(), "AIR-CONFLICT") {
		t.Fatalf("alice cancel terminal run = %v, want AIR-CONFLICT", err)
	}

	// Seed an active pending run in real CTLDB and cancel it via dispatch.
	activeID := "run-e2e-active-cancel"
	if err := w.CTLDB.Write(context.Background(), func(tx port.Tx) error {
		pid := policyID
		return tx.InsertBackupRun(dbackup.Run{
			ID:          activeID,
			PolicyID:    &pid,
			PolicyName:  "policy-web",
			TriggerKind: dbackup.TriggerManual,
			State:       dbackup.RunPending,
			LeaseToken:  "tok-e2e",
			CreatedAt:   time.Now().Unix(),
		})
	}); err != nil {
		t.Fatalf("seed active run: %v", err)
	}

	var cancelRes api.OpResult
	w.Must("alice", api.OpBackupRunCancel, api.BackupIDParams{ID: activeID}, &cancelRes)

	var shown api.BackupRunInfo
	w.Must("alice", api.OpBackupRunShow, api.BackupIDParams{ID: activeID}, &shown)
	if !shown.CancelRequested {
		t.Fatalf("expected cancel_requested=true after backup.run.cancel, got %+v", shown)
	}
}

// TestEntrySSOSessionAndAccountDispatch covers SSO session/account operations
// through real dispatch + authorization.
func TestEntrySSOSessionAndAccountDispatch(t *testing.T) {
	t.Parallel()
	w := world.New(t)

	var sessions []api.SSOSessionInfo
	w.Must("alice", api.OpSSOSessionList, api.Empty{}, &sessions)

	var accounts []api.SSOAccountInfo
	w.Must("alice", api.OpSSOAccountList, api.Empty{}, &accounts)

	// Non-admin bob must be denied on SSO session list & revoke.
	if err := w.As("bob", api.OpSSOSessionList, api.Empty{}, nil); err == nil || !strings.Contains(err.Error(), "AIR-DENIED") {
		t.Fatalf("bob sso.session.list = %v, want AIR-DENIED", err)
	}
	if err := w.As("bob", api.OpSSOSessionRevoke, api.SSOSessionRevokeParams{IDHash: "nonexistent"}, nil); err == nil || !strings.Contains(err.Error(), "AIR-DENIED") {
		t.Fatalf("bob sso.session.revoke = %v, want AIR-DENIED", err)
	}
}

// TestEntrySentinelTelemetryDispatch covers node.telemetry.* read operations
// through real dispatch + authorization.
func TestEntrySentinelTelemetryDispatch(t *testing.T) {
	t.Parallel()
	w := world.New(t)

	var latest []api.NodeTelemetrySnapshot
	w.Must("alice", api.OpNodeTelemetryLatest, api.Empty{}, &latest)

	var traffic []api.NodeTrafficMonthly
	w.Must("alice", api.OpNodeTelemetryTraffic, api.NodeTelemetryTrafficParams{}, &traffic)
}

// TestEntryNotifySilenceAndInhibitDispatch exercises notify.silence.* and
// notify.inhibit.* CRUD through real dispatch + authorization + confirmation
// (no direct Module.Ops() handler bypass).
func TestEntryNotifySilenceAndInhibitDispatch(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	now := time.Now()

	// Non-admin bob is denied from creating silences or inhibit rules.
	if err := w.As("bob", api.OpNotifySilenceCreate, api.NotifySilenceCreateParams{
		Matchers: []api.NotifyMatcherSpec{{Name: "topic", Op: "=", Pattern: "disk.warn"}},
		StartsAt: now.Unix(),
		EndsAt:   now.Add(time.Hour).Unix(),
		Comment:  "unauth",
	}, nil); err == nil || !strings.Contains(err.Error(), "AIR-DENIED") {
		t.Fatalf("bob notify.silence.create = %v, want AIR-DENIED", err)
	}
	if err := w.As("bob", api.OpNotifyInhibitCreate, api.NotifyInhibitCreateParams{
		Name:           "unauth-inhibit",
		SourceMatchers: []api.NotifyMatcherSpec{{Name: "severity", Op: "=", Pattern: "critical"}},
		TargetMatchers: []api.NotifyMatcherSpec{{Name: "severity", Op: "=", Pattern: "warn"}},
	}, nil); err == nil || !strings.Contains(err.Error(), "AIR-DENIED") {
		t.Fatalf("bob notify.inhibit.create = %v, want AIR-DENIED", err)
	}

	// Admin alice creates, gets, lists, and deletes a silence through real dispatch.
	var sil api.NotifySilenceInfo
	w.Must("alice", api.OpNotifySilenceCreate, api.NotifySilenceCreateParams{
		Matchers: []api.NotifyMatcherSpec{{Name: "topic", Op: "=", Pattern: "disk.warn"}},
		StartsAt: now.Unix(),
		EndsAt:   now.Add(time.Hour).Unix(),
		Comment:  "maintenance window",
	}, &sil)
	if sil.ID == "" {
		t.Fatal("expected non-empty silence ID")
	}

	var gotSil api.NotifySilenceInfo
	w.Must("alice", api.OpNotifySilenceGet, api.NotifySilenceIDParams{ID: sil.ID}, &gotSil)
	if gotSil.Comment != "maintenance window" {
		t.Fatalf("silence comment = %q, want %q", gotSil.Comment, "maintenance window")
	}

	var silList api.NotifySilenceListResult
	w.Must("alice", api.OpNotifySilenceList, api.Empty{}, &silList)
	if len(silList.Silences) != 1 || silList.Silences[0].ID != sil.ID {
		t.Fatalf("silence list = %+v, want [%s]", silList.Silences, sil.ID)
	}

	var delSilRes api.OpResult
	w.Must("alice", api.OpNotifySilenceDelete, api.NotifySilenceIDParams{ID: sil.ID}, &delSilRes)

	// Admin alice creates, gets, lists, and deletes an inhibit rule through real dispatch.
	enabled := true
	var inh api.NotifyInhibitInfo
	w.Must("alice", api.OpNotifyInhibitCreate, api.NotifyInhibitCreateParams{
		Name:           "critical-suppresses-warn",
		Enabled:        &enabled,
		SourceMatchers: []api.NotifyMatcherSpec{{Name: "severity", Op: "=", Pattern: "critical"}},
		TargetMatchers: []api.NotifyMatcherSpec{{Name: "severity", Op: "=", Pattern: "warn"}},
		EqualLabels:    []string{"node_id"},
	}, &inh)
	if inh.ID == "" {
		t.Fatal("expected non-empty inhibit ID")
	}

	var gotInh api.NotifyInhibitInfo
	w.Must("alice", api.OpNotifyInhibitGet, api.NotifyInhibitIDParams{ID: inh.ID}, &gotInh)
	if gotInh.Name != "critical-suppresses-warn" {
		t.Fatalf("inhibit name = %q, want critical-suppresses-warn", gotInh.Name)
	}

	var inhList api.NotifyInhibitListResult
	w.Must("alice", api.OpNotifyInhibitList, api.Empty{}, &inhList)
	if len(inhList.Rules) != 1 || inhList.Rules[0].ID != inh.ID {
		t.Fatalf("inhibit list = %+v, want [%s]", inhList.Rules, inh.ID)
	}

	var delInhRes api.OpResult
	w.Must("alice", api.OpNotifyInhibitDelete, api.NotifyInhibitIDParams{ID: inh.ID}, &delInhRes)
}
