// Package backupkit provides real-SQLite backup stores, real ACBK codecs,
// shared in-memory BlobStores, and port contract test suites for backup tests.
// It is a non-world testkit subpackage so L3 module tests and L4 E2E tests
// share a single source of truth without violating world-layer isolation.
package backupkit

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/ctlstore"
)

// SQLiteStore wraps a real template-cloned ctl.db as port.UnitOfWork[port.BackupRepo]
// with strict error-checking test helpers (never swallowing setup errors).
type SQLiteStore struct {
	DB *sqlite.DB
}

var _ port.UnitOfWork[port.BackupRepo] = (*SQLiteStore)(nil)

// NewSQLiteStore opens a fresh real SQLite control-plane DB via ctlstore.
func NewSQLiteStore(t testing.TB) *SQLiteStore {
	t.Helper()
	return &SQLiteStore{DB: ctlstore.New(t, "test")}
}

// Read implements port.UnitOfWork[port.BackupRepo].
func (s *SQLiteStore) Read(ctx context.Context, fn func(port.BackupRepo) error) error {
	return s.DB.Read(ctx, func(tx port.Tx) error { return fn(tx) })
}

// Write implements port.UnitOfWork[port.BackupRepo].
func (s *SQLiteStore) Write(ctx context.Context, fn func(port.BackupRepo) error) error {
	return s.DB.Write(ctx, func(tx port.Tx) error { return fn(tx) })
}

// MustSeedNode inserts a node row so Spoke backup policies satisfy FK constraints.
func (s *SQLiteStore) MustSeedNode(t testing.TB, nodeID string) {
	t.Helper()
	if err := s.DB.Write(context.Background(), func(tx port.Tx) error {
		return tx.NodePut(dn.Node{
			ID:        nodeID,
			Name:      nodeID,
			Status:    dn.StatusOnline,
			CertFP:    "fp-" + nodeID,
			PublicKey: "pk-" + nodeID,
		})
	}); err != nil {
		t.Fatalf("MustSeedNode(%s): %v", nodeID, err)
	}
}

// MustInsertTarget inserts a target row, failing t immediately on any error.
func (s *SQLiteStore) MustInsertTarget(t testing.TB, tg dbackup.Target) {
	t.Helper()
	if tg.Kind == "" {
		tg.Kind = dbackup.TargetFilesystem
	}
	if tg.ConfigJSON == "" {
		tg.ConfigJSON = `{"path":"/tmp"}`
	}
	if tg.TransferMode == "" {
		tg.TransferMode = dbackup.TransferHubRelay
	}
	if tg.NetworkScope == "" {
		tg.NetworkScope = dbackup.NetworkPublic
	}
	if tg.ConditionalCreate == "" {
		tg.ConditionalCreate = dbackup.ConditionalRequired
	}
	if tg.RetentionLockJSON == "" {
		tg.RetentionLockJSON = `{"mode":"none"}`
	}
	if tg.ProbeState == "" {
		tg.ProbeState = dbackup.ProbePassed
	}
	if tg.CreatedBy == "" {
		tg.CreatedBy = "admin"
	}
	if tg.CreatedAt == 0 {
		tg.CreatedAt = 1
	}
	if tg.UpdatedAt == 0 {
		tg.UpdatedAt = tg.CreatedAt
	}
	if tg.Kind != dbackup.TargetFilesystem && len(tg.SecretSealed) == 0 {
		tg.SecretSealed = []byte("sealed:test-secret")
	}
	if tg.NodeID != nil && *tg.NodeID != "" {
		s.MustSeedNode(t, *tg.NodeID)
	}
	if err := s.Write(context.Background(), func(r port.BackupRepo) error {
		return r.InsertBackupTarget(tg)
	}); err != nil {
		t.Fatalf("MustInsertTarget(%s): %v", tg.ID, err)
	}
}

// MustInsertPolicy inserts a policy row, failing t immediately on any error.
func (s *SQLiteStore) MustInsertPolicy(t testing.TB, p dbackup.Policy) {
	t.Helper()
	if p.SourceKind == "" {
		p.SourceKind = dbackup.SourceHubControl
	}
	if p.SourceSpecJSON == "" {
		p.SourceSpecJSON = `{}`
	}
	if p.ScheduleExpr == "" {
		p.ScheduleExpr = "@daily"
	}
	if p.Timezone == "" {
		p.Timezone = "UTC"
	}
	if p.MisfirePolicy == "" {
		p.MisfirePolicy = dbackup.MisfireSkip
	}
	if p.RetentionJSON == "" {
		p.RetentionJSON = `{"keep_last":1,"min_keep":1}`
	}
	if p.RestoreDrillDays == 0 {
		p.RestoreDrillDays = 30
	}
	if p.FailureAlertThreshold == 0 {
		p.FailureAlertThreshold = 3
	}
	if p.CreatedBy == "" {
		p.CreatedBy = "admin"
	}
	if p.CreatedAt == 0 {
		p.CreatedAt = 1
	}
	if p.UpdatedAt == 0 {
		p.UpdatedAt = p.CreatedAt
	}
	if p.NodeID != nil && *p.NodeID != "" {
		s.MustSeedNode(t, *p.NodeID)
	}
	if err := s.Write(context.Background(), func(r port.BackupRepo) error {
		return r.InsertBackupPolicy(p)
	}); err != nil {
		t.Fatalf("MustInsertPolicy(%s): %v", p.ID, err)
	}
}

// MustInsertRun inserts a backup run row, failing t immediately on any error.
func (s *SQLiteStore) MustInsertRun(t testing.TB, run dbackup.Run) {
	t.Helper()
	if run.TriggerKind == "" {
		run.TriggerKind = dbackup.TriggerManual
	}
	if run.State == "" {
		run.State = dbackup.RunPending
	}
	if run.CreatedAt == 0 {
		run.CreatedAt = 1
	}
	if err := s.Write(context.Background(), func(r port.BackupRepo) error {
		return r.InsertBackupRun(run)
	}); err != nil {
		t.Fatalf("MustInsertRun(%s): %v", run.ID, err)
	}
}

// MustInsertSnapshot inserts a snapshot row, failing t immediately on any error.
func (s *SQLiteStore) MustInsertSnapshot(t testing.TB, snap dbackup.Snapshot) {
	t.Helper()
	if snap.CreatedAt == 0 {
		snap.CreatedAt = 1
	}
	if snap.EnvelopeKind == "" {
		snap.EnvelopeKind = dbackup.EnvelopeTargetKey
	}
	if snap.EnvelopeKind == dbackup.EnvelopeRecoveryX25519 && snap.RecoveryKeyFP == nil {
		fp := "fp-test"
		snap.RecoveryKeyFP = &fp
	}
	if snap.CiphertextBytes <= 0 {
		snap.CiphertextBytes = 1
	}
	if snap.VerifyState == "" {
		snap.VerifyState = dbackup.VerifyUnverified
	}
	if snap.ObjectKey == "" {
		snap.ObjectKey = "obj/" + snap.ID
	}
	if snap.ManifestKey == "" {
		snap.ManifestKey = "man/" + snap.ID
	}
	if snap.RunID == "" {
		snap.RunID = "seed-run-" + snap.ID
	}
	// Ensure referenced run exists for FK integrity if not already inserted.
	var hasRun bool
	_ = s.Read(context.Background(), func(r port.BackupRepo) error {
		_, ok, err := r.GetBackupRun(snap.RunID)
		hasRun = ok
		return err
	})
	if !hasRun {
		pid := snap.PolicyID
		s.MustInsertRun(t, dbackup.Run{
			ID: snap.RunID, PolicyID: &pid, PolicyName: pid,
			TriggerKind: dbackup.TriggerManual, State: dbackup.RunSucceeded,
			CreatedAt: snap.CreatedAt,
		})
	}
	if err := s.Write(context.Background(), func(r port.BackupRepo) error {
		return r.InsertBackupSnapshot(snap)
	}); err != nil {
		t.Fatalf("MustInsertSnapshot(%s): %v", snap.ID, err)
	}
}

// MustGetRun reads a run by ID and fails t if missing or on DB error.
func (s *SQLiteStore) MustGetRun(t testing.TB, id string) dbackup.Run {
	t.Helper()
	var out dbackup.Run
	var ok bool
	if err := s.Read(context.Background(), func(r port.BackupRepo) error {
		var err error
		out, ok, err = r.GetBackupRun(id)
		return err
	}); err != nil {
		t.Fatalf("GetBackupRun(%s): %v", id, err)
	}
	if !ok {
		t.Fatalf("backup run %q not found", id)
	}
	return out
}

// MustGetSnapshot reads a snapshot by ID and fails t if missing or on DB error.
func (s *SQLiteStore) MustGetSnapshot(t testing.TB, id string) dbackup.Snapshot {
	t.Helper()
	var out dbackup.Snapshot
	var ok bool
	if err := s.Read(context.Background(), func(r port.BackupRepo) error {
		var err error
		out, ok, err = r.GetBackupSnapshot(id)
		return err
	}); err != nil {
		t.Fatalf("GetBackupSnapshot(%s): %v", id, err)
	}
	if !ok {
		t.Fatalf("backup snapshot %q not found", id)
	}
	return out
}

// MustInsertRecoveryKey inserts a recovery key row, failing t on error.
func (s *SQLiteStore) MustInsertRecoveryKey(t testing.TB, rk dbackup.RecoveryKey) {
	t.Helper()
	if rk.CreatedBy == "" {
		rk.CreatedBy = "admin"
	}
	if rk.CreatedAt == 0 {
		rk.CreatedAt = 1
	}
	if err := s.Write(context.Background(), func(r port.BackupRepo) error {
		return r.InsertRecoveryKey(rk)
	}); err != nil {
		t.Fatalf("MustInsertRecoveryKey(%s): %v", rk.ID, err)
	}
}

// MustGetPolicy reads a policy by ID and fails t if missing or on error.
func (s *SQLiteStore) MustGetPolicy(t testing.TB, id string) dbackup.Policy {
	t.Helper()
	var out dbackup.Policy
	var ok bool
	if err := s.Read(context.Background(), func(r port.BackupRepo) error {
		var err error
		out, ok, err = r.GetBackupPolicy(id)
		return err
	}); err != nil {
		t.Fatalf("GetBackupPolicy(%s): %v", id, err)
	}
	if !ok {
		t.Fatalf("backup policy %q not found", id)
	}
	return out
}

// MustGetTarget reads a target by ID and fails t if missing or on error.
func (s *SQLiteStore) MustGetTarget(t testing.TB, id string) dbackup.Target {
	t.Helper()
	var out dbackup.Target
	var ok bool
	if err := s.Read(context.Background(), func(r port.BackupRepo) error {
		var err error
		out, ok, err = r.GetBackupTarget(id)
		return err
	}); err != nil {
		t.Fatalf("GetBackupTarget(%s): %v", id, err)
	}
	if !ok {
		t.Fatalf("backup target %q not found", id)
	}
	return out
}

// MustUpdatePolicy updates a policy row, failing t on error.
func (s *SQLiteStore) MustUpdatePolicy(t testing.TB, p dbackup.Policy) {
	t.Helper()
	if err := s.Write(context.Background(), func(r port.BackupRepo) error {
		return r.UpdateBackupPolicy(p)
	}); err != nil {
		t.Fatalf("MustUpdatePolicy(%s): %v", p.ID, err)
	}
}

// ListRuns returns all runs for policyID (or all runs if policyID == "").
func (s *SQLiteStore) ListRuns(t testing.TB, policyID string) []dbackup.Run {
	t.Helper()
	var out []dbackup.Run
	if err := s.Read(context.Background(), func(r port.BackupRepo) error {
		var err error
		out, err = r.ListBackupRuns(policyID, 1000)
		return err
	}); err != nil {
		t.Fatalf("ListBackupRuns(%s): %v", policyID, err)
	}
	return out
}

// ListSnapshots returns snapshots for policyID.
func (s *SQLiteStore) ListSnapshots(t testing.TB, policyID string, includeDeleted bool) []dbackup.Snapshot {
	t.Helper()
	var out []dbackup.Snapshot
	if err := s.Read(context.Background(), func(r port.BackupRepo) error {
		var err error
		out, err = r.ListBackupSnapshots(policyID, includeDeleted)
		return err
	}); err != nil {
		t.Fatalf("ListBackupSnapshots(%s): %v", policyID, err)
	}
	return out
}

// HasLease reports whether policyID currently holds an active row in backup_leases.
func (s *SQLiteStore) HasLease(t testing.TB, policyID string) bool {
	t.Helper()
	var held bool
	// Probe by checking whether acquiring a temporary lease fails, then roll back via error.
	probeErr := context.Canceled
	_ = s.Write(context.Background(), func(r port.BackupRepo) error {
		if err := r.InsertBackupRun(dbackup.Run{
			ID: "__lease_probe_run__", PolicyName: "probe",
			TriggerKind: dbackup.TriggerManual, State: dbackup.RunPending, CreatedAt: 1,
		}); err != nil {
			return err
		}
		ok, err := r.AcquireBackupLease(dbackup.Lease{
			PolicyID: policyID, RunID: "__lease_probe_run__", LeaseToken: "__probe__", LeasedUntil: 9999999999,
		})
		if err != nil {
			return err
		}
		held = !ok
		return probeErr // always roll back probe
	})
	return held
}

// MustAcquireLease acquires a backup lease, failing t on error or conflict.
func (s *SQLiteStore) MustAcquireLease(t testing.TB, l dbackup.Lease) {
	t.Helper()
	if err := s.Write(context.Background(), func(r port.BackupRepo) error {
		ok, err := r.AcquireBackupLease(l)
		if err != nil {
			return err
		}
		if !ok {
			t.Fatalf("MustAcquireLease(%s): lease already held", l.PolicyID)
		}
		return nil
	}); err != nil {
		t.Fatalf("MustAcquireLease(%s): %v", l.PolicyID, err)
	}
}

// InstallationID returns the DB's real installation_id.
func (s *SQLiteStore) InstallationID(t testing.TB) string {
	t.Helper()
	var id string
	if err := s.Read(context.Background(), func(r port.BackupRepo) error {
		var err error
		id, err = r.InstallationID()
		return err
	}); err != nil {
		t.Fatalf("InstallationID: %v", err)
	}
	return id
}
