package e2e_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
)

// detail is a string field of an operation's result detail.
func detail(r api.OpResult, key string) string {
	m, _ := r.Detail.(map[string]any)
	s, _ := m[key].(string)
	return s
}

func setupBackupTargetAndPolicy(t *testing.T, w *world.World, targetDir, svcName string) (targetID, policyID string) {
	t.Helper()
	cfgJSON, _ := json.Marshal(map[string]any{"path": targetDir, "prefix": "svc"})
	var tRes api.BackupTargetInfo
	w.Must("alice", api.OpBackupTargetCreate, api.BackupTargetCreateParams{
		Name:              "local-fs-" + svcName,
		Kind:              "filesystem",
		Config:            cfgJSON,
		GenerateTargetKey: true,
		TransferMode:      "hub_relay",
		NetworkScope:      "private_allowed",
		ConditionalCreate: "required",
		RetentionLock:     json.RawMessage(`{"mode":"none"}`),
		Enabled:           ptrOf(true),
	}, &tRes)

	srcJSON, _ := json.Marshal(map[string]any{"service_name": svcName})
	enabled := true
	drill := 0
	thresh := 1
	var pRes api.BackupPolicyInfo
	w.Must("alice", api.OpBackupPolicyCreate, api.BackupPolicyCreateParams{
		Name:                  "policy-" + svcName,
		SourceKind:            "service_docker",
		SourceSpec:            srcJSON,
		TargetID:              tRes.ID,
		ScheduleExpr:          "@daily",
		Timezone:              "UTC",
		MisfirePolicy:         "skip",
		Retention:             json.RawMessage(`{"keep_last":5,"min_keep":1}`),
		RestoreDrillDays:      &drill,
		FailureAlertThreshold: &thresh,
		Enabled:               &enabled,
	}, &pRes)
	return tRes.ID, pRes.ID
}

// TestDockerBackupRestore verifies that service.backup and service.restore are
// completely converged to ACBK (.acbk + .manifest.json), with selective mount
// restore, admin/critical authorization, tamper & raw .tar.gz rejection, and
// removal of legacy backup.list / .remaps.json paths.
func TestDockerBackupRestore(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	st := dockerState()
	st.Containers[0].Mounts = append(st.Containers[0].Mounts, fakedocker.Mount{Type: "volume", Name: "data", Destination: "/data", RW: true})
	e := w.StartDocker(st, fakedocker.Options{})
	e.SetData("volume:data", map[string]string{"a.txt": "one", "sub/b.txt": "two"})
	e.SetData("bind:/srv/web-data", map[string]string{"index.html": "hi"})
	adoptContainer(t, w, "web")

	targetDir := t.TempDir()
	_, policyID := setupBackupTargetAndPolicy(t, w, targetDir, "web")

	// Legacy backup.list op must be completely removed.
	if err := w.As("bob", "service.ext.docker.backup.list", api.ExtServiceParams{Name: "web"}, nil); err == nil {
		t.Fatalf("legacy service.ext.docker.backup.list should be removed")
	}

	// Backup with an invalid mount path is rejected.
	if err := w.As("alice", api.OpServiceBackup, api.ServiceBackupParams{Name: "web", PolicyID: policyID, Mounts: []string{"/nope"}}, nil); err == nil {
		t.Fatalf("expected error for invalid mount path")
	}

	// Run ACBK service.backup.
	var res api.OpResult
	if err := w.As("alice", api.OpServiceBackup, api.ServiceBackupParams{Name: "web", PolicyID: policyID}, &res); err != nil {
		var runs api.BackupRunListResult
		_ = w.As("alice", api.OpBackupRunList, api.BackupRunListParams{PolicyID: policyID}, &runs)
		t.Fatalf("service.backup failed: %v; runs=%+v", err, runs.Runs)
	}
	snapID := detail(res, "snapshot_id")
	if snapID == "" {
		t.Fatalf("expected snapshot_id in result detail: %+v", res)
	}

	// Verify snapshot persisted in backup_snapshots with .acbk object key and no legacy .tar.gz / .remaps.json files.
	var snaps api.BackupSnapshotListResult
	w.Must("alice", api.OpBackupSnapshotList, api.BackupSnapshotListParams{PolicyID: policyID}, &snaps)
	if len(snaps.Snapshots) != 1 || snaps.Snapshots[0].ID != snapID || !strings.HasSuffix(snaps.Snapshots[0].ObjectKey, ".acbk") {
		t.Fatalf("unexpected snapshots: %+v", snaps.Snapshots)
	}
	acbkPath := filepath.Join(targetDir, filepath.FromSlash(snaps.Snapshots[0].ObjectKey))
	manifestPath := filepath.Join(targetDir, filepath.FromSlash(snaps.Snapshots[0].ManifestKey))
	if _, err := os.Stat(acbkPath); err != nil {
		t.Fatalf("missing .acbk file: %v", err)
	}
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("missing .manifest.json sidecar: %v", err)
	}
	if entries, err := os.ReadDir(w.DockerArchives); err == nil && len(entries) > 0 {
		t.Fatalf("legacy DockerArchives directory should remain empty, got %d entries", len(entries))
	}

	// Mutate mount data.
	e.SetData("volume:data", map[string]string{"a.txt": "changed", "c.txt": "new"})
	e.SetData("bind:/srv/web-data", map[string]string{"index.html": "edited"})

	// Non-admin bob cannot restore even with service.restart.
	restore := api.ServiceRestoreParams{Name: "web", SnapshotID: snapID, Mounts: []string{"/data"}}
	w.Permit("bob", "service.restart")
	if err := w.As("bob", api.OpServiceRestore, restore, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob restores: %v", err)
	}

	// Selective mount restore (/data only).
	before := len(e.Requests())
	w.Must("alice", api.OpServiceRestore, restore, nil)
	if d := e.Data("volume:data"); d["a.txt"] != "one" || d["sub/b.txt"] != "two" || d["c.txt"] != "new" {
		t.Fatalf("volume after selective restore: %v", d)
	}
	if d := e.Data("bind:/srv/web-data"); d["index.html"] != "edited" {
		t.Fatalf("unselected mount was modified: %v", d)
	}
	var acts []string
	for _, r := range e.Requests()[before:] {
		if strings.HasSuffix(r, "/stop") || strings.HasSuffix(r, "/start") || strings.Contains(r, "/archive?") {
			acts = append(acts, r[strings.LastIndex(r, "/"):])
		}
	}
	if len(acts) != 3 || acts[0] != "/stop" || !strings.HasPrefix(acts[1], "/archive?") || acts[2] != "/start" || containerStatus(w, "web") != "running" {
		t.Fatalf("restore acts %v, status %s", acts, containerStatus(w, "web"))
	}

	// Unknown snapshot rejected.
	if err := w.As("alice", api.OpServiceRestore, api.ServiceRestoreParams{Name: "web", SnapshotID: "gone"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("expected not found for unknown snapshot, got %v", err)
	}

	// Replacing .acbk with a raw .tar.gz or tampered ciphertext must be rejected cleanly.
	origBytes, err := os.ReadFile(acbkPath)
	if err != nil {
		t.Fatal(err)
	}
	// Gzip magic header (raw .tar.gz) must be rejected.
	if err := os.WriteFile(acbkPath, []byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00}, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.As("alice", api.OpServiceRestore, api.ServiceRestoreParams{Name: "web", SnapshotID: snapID}, nil); err == nil {
		t.Fatalf("expected raw .tar.gz to be rejected by ACBK decoder")
	}
	// Tampered ACBK payload must be rejected.
	tampered := append([]byte(nil), origBytes...)
	tampered[len(tampered)-1] ^= 0xff
	if err := os.WriteFile(acbkPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.As("alice", api.OpServiceRestore, api.ServiceRestoreParams{Name: "web", SnapshotID: snapID}, nil); err == nil {
		t.Fatalf("expected tampered .acbk to be rejected")
	}

	// Restore original .acbk and verify full restore recovers /usr/share/nginx/html as well.
	if err := os.WriteFile(acbkPath, origBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceRestore, api.ServiceRestoreParams{Name: "web", SnapshotID: snapID}, nil)
	if d := e.Data("bind:/srv/web-data"); d["index.html"] != "hi" {
		t.Fatalf("full restore failed on bind mount: %v", d)
	}
}
