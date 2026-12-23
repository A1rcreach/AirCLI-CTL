package sqlite

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/redact"
)

func (t *txn) BackupStartupState() (dbackup.StartupState, error) {
	var st dbackup.StartupState
	var hasOrphans int
	err := t.tx.QueryRow(`
		SELECT
			(SELECT COUNT(*) FROM backup_policies p
			 JOIN backup_targets tg ON tg.id = p.target_id
			 WHERE p.enabled = 1 AND tg.enabled = 1),
			EXISTS(SELECT 1 FROM backup_runs WHERE state IN ('pending', 'running')) OR EXISTS(SELECT 1 FROM backup_leases)
	`).Scan(&st.EnabledCount, &hasOrphans)
	st.HasOrphans = hasOrphans != 0
	return st, err
}

func (t *txn) ActiveRecoveryKey() (dbackup.RecoveryKey, bool, error) {
	var k dbackup.RecoveryKey
	var active int
	var retired sql.NullInt64
	err := t.tx.QueryRow(`
		SELECT id, fingerprint, pub_x25519, active, created_by, created_at, retired_at
		FROM backup_recovery_keys WHERE active = 1
	`).Scan(&k.ID, &k.Fingerprint, &k.PubX25519, &active, &k.CreatedBy, &k.CreatedAt, &retired)
	if errors.Is(err, sql.ErrNoRows) {
		return dbackup.RecoveryKey{}, false, nil
	}
	if err != nil {
		return dbackup.RecoveryKey{}, false, err
	}
	k.Active = active != 0
	if retired.Valid {
		v := retired.Int64
		k.RetiredAt = &v
	}
	return k, true, nil
}

func (t *txn) ListRecoveryKeys() ([]dbackup.RecoveryKey, error) {
	rows, err := t.tx.Query(`
		SELECT id, fingerprint, pub_x25519, active, created_by, created_at, retired_at
		FROM backup_recovery_keys ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []dbackup.RecoveryKey{}
	for rows.Next() {
		var k dbackup.RecoveryKey
		var active int
		var retired sql.NullInt64
		if err := rows.Scan(&k.ID, &k.Fingerprint, &k.PubX25519, &active, &k.CreatedBy, &k.CreatedAt, &retired); err != nil {
			return nil, err
		}
		k.Active = active != 0
		if retired.Valid {
			v := retired.Int64
			k.RetiredAt = &v
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (t *txn) InsertRecoveryKey(k dbackup.RecoveryKey) error {
	active := 0
	if k.Active {
		active = 1
	}
	_, err := t.tx.Exec(`
		INSERT INTO backup_recovery_keys(id, fingerprint, pub_x25519, active, created_by, created_at, retired_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)
	`, k.ID, k.Fingerprint, k.PubX25519, active, k.CreatedBy, k.CreatedAt, nullInt64(k.RetiredAt))
	if isUniqueConstraint(err) {
		return fault.New(fault.Conflict, "recovery key already exists or active key conflict")
	}
	return err
}

func (t *txn) RetireActiveRecoveryKeys(at int64) error {
	_, err := t.tx.Exec(`UPDATE backup_recovery_keys SET active = 0, retired_at = ? WHERE active = 1`, at)
	return err
}

func (t *txn) CountSnapshotsByRecoveryFP(fp string) (int, error) {
	var n int
	err := t.tx.QueryRow(`SELECT COUNT(*) FROM backup_snapshots WHERE recovery_key_fp = ? AND deleted_at IS NULL`, fp).Scan(&n)
	return n, err
}

func scanBackupTarget(scan func(dest ...any) error) (dbackup.Target, error) {
	var tg dbackup.Target
	var kind, transfer, scope, cond, probe string
	var nodeID sql.NullString
	var enabled int
	var probedAt sql.NullInt64
	err := scan(
		&tg.ID, &tg.Name, &kind, &nodeID, &tg.ConfigJSON, &tg.SecretSealed, &tg.TargetKeySealed,
		&transfer, &scope, &cond, &tg.RetentionLockJSON, &enabled, &probe, &tg.ProbeDetail, &probedAt,
		&tg.CreatedBy, &tg.CreatedAt, &tg.UpdatedAt,
	)
	if err != nil {
		return dbackup.Target{}, err
	}
	tg.Kind = dbackup.TargetKind(kind)
	tg.TransferMode = dbackup.TransferMode(transfer)
	tg.NetworkScope = dbackup.NetworkScope(scope)
	tg.ConditionalCreate = dbackup.ConditionalCreate(cond)
	tg.ProbeState = dbackup.ProbeState(probe)
	tg.Enabled = enabled != 0
	if nodeID.Valid {
		v := nodeID.String
		tg.NodeID = &v
	}
	if probedAt.Valid {
		v := probedAt.Int64
		tg.ProbedAt = &v
	}
	return tg, nil
}

const targetCols = `id, name, kind, node_id, config_json, secret_sealed, target_key_sealed,
	transfer_mode, network_scope, conditional_create, retention_lock_json,
	enabled, probe_state, probe_detail, probed_at, created_by, created_at, updated_at`

func (t *txn) ListBackupTargets() ([]dbackup.Target, error) {
	rows, err := t.tx.Query(`SELECT ` + targetCols + ` FROM backup_targets ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []dbackup.Target{}
	for rows.Next() {
		tg, err := scanBackupTarget(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, tg)
	}
	return out, rows.Err()
}

func (t *txn) GetBackupTarget(id string) (dbackup.Target, bool, error) {
	tg, err := scanBackupTarget(t.tx.QueryRow(`SELECT `+targetCols+` FROM backup_targets WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return dbackup.Target{}, false, nil
	}
	if err != nil {
		return dbackup.Target{}, false, err
	}
	return tg, true, nil
}

func (t *txn) InsertBackupTarget(tg dbackup.Target) error {
	enabled := 0
	if tg.Enabled {
		enabled = 1
	}
	_, err := t.tx.Exec(`
		INSERT INTO backup_targets(`+targetCols+`)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, tg.ID, tg.Name, string(tg.Kind), nullString(tg.NodeID), tg.ConfigJSON,
		tg.SecretSealed, tg.TargetKeySealed,
		string(tg.TransferMode), string(tg.NetworkScope), string(tg.ConditionalCreate),
		tg.RetentionLockJSON, enabled, string(tg.ProbeState), tg.ProbeDetail, nullInt64(tg.ProbedAt),
		tg.CreatedBy, tg.CreatedAt, tg.UpdatedAt)
	if isUniqueConstraint(err) {
		return fault.New(fault.Conflict, "backup target %q already exists", tg.Name)
	}
	return err
}

func (t *txn) UpdateBackupTarget(tg dbackup.Target) error {
	enabled := 0
	if tg.Enabled {
		enabled = 1
	}
	n, err := t.exec(`
		UPDATE backup_targets
		SET name=?, config_json=?, secret_sealed=?, target_key_sealed=?,
		    transfer_mode=?, network_scope=?, conditional_create=?, retention_lock_json=?,
		    enabled=?, probe_state=?, probe_detail=?, probed_at=?, updated_at=?
		WHERE id=?
	`, tg.Name, tg.ConfigJSON, tg.SecretSealed, tg.TargetKeySealed,
		string(tg.TransferMode), string(tg.NetworkScope), string(tg.ConditionalCreate),
		tg.RetentionLockJSON, enabled, string(tg.ProbeState), tg.ProbeDetail, nullInt64(tg.ProbedAt),
		tg.UpdatedAt, tg.ID)
	if isUniqueConstraint(err) {
		return fault.New(fault.Conflict, "backup target name %q already exists", tg.Name)
	}
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.New(fault.NotFound, "backup target %q not found", tg.ID)
	}
	return nil
}

func (t *txn) UpdateBackupTargetProbe(id string, state dbackup.ProbeState, detail string, at int64) error {
	n, err := t.exec(`UPDATE backup_targets SET probe_state=?, probe_detail=?, probed_at=?, updated_at=? WHERE id=?`,
		string(state), detail, at, at, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.New(fault.NotFound, "backup target %q not found", id)
	}
	return nil
}

func (t *txn) DeleteBackupTarget(id string) error {
	n, err := t.exec(`DELETE FROM backup_targets WHERE id=?`, id)
	if err != nil {
		return fault.New(fault.Conflict, "backup target %q is still referenced: %v", id, err)
	}
	if n == 0 {
		return fault.New(fault.NotFound, "backup target %q not found", id)
	}
	return nil
}

const policyCols = `id, name, source_kind, node_id, source_spec_json, target_id,
	schedule_expr, timezone, misfire_policy, retention_json, verify_schedule_expr,
	restore_drill_days, failure_alert_threshold, enabled, next_run_at, next_verify_at,
	last_run_at, consecutive_failures, chain_head_sha256, chain_anchor_sha256, created_by, created_at, updated_at`

func scanBackupPolicy(scan func(dest ...any) error) (dbackup.Policy, error) {
	var p dbackup.Policy
	var srcKind, misfire string
	var nodeID, verifyExpr sql.NullString
	var enabled int
	var nextRun, nextVerify, lastRun sql.NullInt64
	err := scan(
		&p.ID, &p.Name, &srcKind, &nodeID, &p.SourceSpecJSON, &p.TargetID,
		&p.ScheduleExpr, &p.Timezone, &misfire, &p.RetentionJSON, &verifyExpr,
		&p.RestoreDrillDays, &p.FailureAlertThreshold, &enabled,
		&nextRun, &nextVerify, &lastRun, &p.ConsecutiveFailures, &p.ChainHeadSHA256, &p.ChainAnchorSHA256,
		&p.CreatedBy, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return dbackup.Policy{}, err
	}
	p.SourceKind = dbackup.SourceKind(srcKind)
	p.MisfirePolicy = dbackup.MisfirePolicy(misfire)
	p.Enabled = enabled != 0
	if nodeID.Valid {
		v := nodeID.String
		p.NodeID = &v
	}
	if verifyExpr.Valid {
		v := verifyExpr.String
		p.VerifyScheduleExpr = &v
	}
	if nextRun.Valid {
		v := nextRun.Int64
		p.NextRunAt = &v
	}
	if nextVerify.Valid {
		v := nextVerify.Int64
		p.NextVerifyAt = &v
	}
	if lastRun.Valid {
		v := lastRun.Int64
		p.LastRunAt = &v
	}
	return p, nil
}

func (t *txn) ListBackupPolicies() ([]dbackup.Policy, error) {
	rows, err := t.tx.Query(`SELECT ` + policyCols + ` FROM backup_policies ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []dbackup.Policy{}
	for rows.Next() {
		p, err := scanBackupPolicy(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (t *txn) ListBackupPoliciesByTarget(targetID string) ([]dbackup.Policy, error) {
	rows, err := t.tx.Query(`SELECT `+policyCols+` FROM backup_policies WHERE target_id=? ORDER BY name`, targetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []dbackup.Policy{}
	for rows.Next() {
		p, err := scanBackupPolicy(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (t *txn) GetBackupPolicy(id string) (dbackup.Policy, bool, error) {
	p, err := scanBackupPolicy(t.tx.QueryRow(`SELECT `+policyCols+` FROM backup_policies WHERE id=?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return dbackup.Policy{}, false, nil
	}
	if err != nil {
		return dbackup.Policy{}, false, err
	}
	return p, true, nil
}

func (t *txn) InsertBackupPolicy(p dbackup.Policy) error {
	enabled := 0
	if p.Enabled {
		enabled = 1
	}
	_, err := t.tx.Exec(`
		INSERT INTO backup_policies(`+policyCols+`)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, p.ID, p.Name, string(p.SourceKind), nullString(p.NodeID), p.SourceSpecJSON, p.TargetID,
		p.ScheduleExpr, p.Timezone, string(p.MisfirePolicy), p.RetentionJSON, nullString(p.VerifyScheduleExpr),
		p.RestoreDrillDays, p.FailureAlertThreshold, enabled,
		nullInt64(p.NextRunAt), nullInt64(p.NextVerifyAt), nullInt64(p.LastRunAt),
		p.ConsecutiveFailures, p.ChainHeadSHA256, p.ChainAnchorSHA256, p.CreatedBy, p.CreatedAt, p.UpdatedAt)
	if isUniqueConstraint(err) {
		return fault.New(fault.Conflict, "backup policy %q conflicts with an existing policy", p.Name)
	}
	return err
}

func (t *txn) UpdateBackupPolicy(p dbackup.Policy) error {
	enabled := 0
	if p.Enabled {
		enabled = 1
	}
	n, err := t.exec(`
		UPDATE backup_policies
		SET name=?, source_spec_json=?, target_id=?, schedule_expr=?, timezone=?,
		    misfire_policy=?, retention_json=?, verify_schedule_expr=?,
		    restore_drill_days=?, failure_alert_threshold=?, enabled=?,
		    next_run_at=?, next_verify_at=?, chain_head_sha256=?, chain_anchor_sha256=?, updated_at=?
		WHERE id=?
	`, p.Name, p.SourceSpecJSON, p.TargetID, p.ScheduleExpr, p.Timezone,
		string(p.MisfirePolicy), p.RetentionJSON, nullString(p.VerifyScheduleExpr),
		p.RestoreDrillDays, p.FailureAlertThreshold, enabled,
		nullInt64(p.NextRunAt), nullInt64(p.NextVerifyAt), p.ChainHeadSHA256, p.ChainAnchorSHA256, p.UpdatedAt, p.ID)
	if isUniqueConstraint(err) {
		return fault.New(fault.Conflict, "backup policy %q conflicts with an existing policy", p.Name)
	}
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.New(fault.NotFound, "backup policy %q not found", p.ID)
	}
	return nil
}

func (t *txn) SetBackupPolicyEnabled(id string, enabled bool, nextRunAt, nextVerifyAt *int64, updatedAt int64) error {
	en := 0
	if enabled {
		en = 1
	}
	n, err := t.exec(`UPDATE backup_policies SET enabled=?, next_run_at=?, next_verify_at=?, updated_at=? WHERE id=?`,
		en, nullInt64(nextRunAt), nullInt64(nextVerifyAt), updatedAt, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.New(fault.NotFound, "backup policy %q not found", id)
	}
	return nil
}

func (t *txn) UpdateBackupPolicyAfterRun(id string, lastRunAt int64, nextRunAt *int64, consecutiveFailures int, chainHead string, updatedAt int64) error {
	_, err := t.tx.Exec(`
		UPDATE backup_policies
		SET last_run_at=?, next_run_at=?, consecutive_failures=?, chain_head_sha256=?, updated_at=?
		WHERE id=?
	`, lastRunAt, nullInt64(nextRunAt), consecutiveFailures, chainHead, updatedAt, id)
	return err
}

func (t *txn) UpdateBackupPolicySchedule(id string, nextRunAt, nextVerifyAt *int64, updatedAt int64) error {
	_, err := t.tx.Exec(`UPDATE backup_policies SET next_run_at=?, next_verify_at=?, updated_at=? WHERE id=?`,
		nullInt64(nextRunAt), nullInt64(nextVerifyAt), updatedAt, id)
	return err
}

func (t *txn) UpdateBackupPolicyChainAnchor(id, chainAnchor string, updatedAt int64) error {
	_, err := t.tx.Exec(`UPDATE backup_policies SET chain_anchor_sha256=?, updated_at=? WHERE id=?`,
		chainAnchor, updatedAt, id)
	return err
}

func (t *txn) DeleteBackupPolicy(id string) error {
	n, err := t.exec(`DELETE FROM backup_policies WHERE id=?`, id)
	if err != nil {
		return fault.New(fault.Conflict, "backup policy %q still has snapshots: %v", id, err)
	}
	if n == 0 {
		return fault.New(fault.NotFound, "backup policy %q not found", id)
	}
	return nil
}

const runCols = `id, policy_id, policy_name, node_id, trigger_kind, scheduled_for,
	state, cancel_requested, lease_token, started_at, finished_at,
	bytes_written, error_code, error_detail, created_at`

func scanBackupRun(scan func(dest ...any) error) (dbackup.Run, error) {
	var r dbackup.Run
	var policyID, nodeID sql.NullString
	var trig, state string
	var schedFor, startedAt, finishedAt sql.NullInt64
	var cancelReq int
	err := scan(
		&r.ID, &policyID, &r.PolicyName, &nodeID, &trig, &schedFor,
		&state, &cancelReq, &r.LeaseToken, &startedAt, &finishedAt,
		&r.BytesWritten, &r.ErrorCode, &r.ErrorDetail, &r.CreatedAt,
	)
	if err != nil {
		return dbackup.Run{}, err
	}
	r.TriggerKind = dbackup.TriggerKind(trig)
	r.State = dbackup.RunState(state)
	r.CancelRequested = cancelReq != 0
	if policyID.Valid {
		v := policyID.String
		r.PolicyID = &v
	}
	if nodeID.Valid {
		v := nodeID.String
		r.NodeID = &v
	}
	if schedFor.Valid {
		v := schedFor.Int64
		r.ScheduledFor = &v
	}
	if startedAt.Valid {
		v := startedAt.Int64
		r.StartedAt = &v
	}
	if finishedAt.Valid {
		v := finishedAt.Int64
		r.FinishedAt = &v
	}
	return r, nil
}

func (t *txn) InsertBackupRun(r dbackup.Run) error {
	cancelReq := 0
	if r.CancelRequested {
		cancelReq = 1
	}
	_, err := t.tx.Exec(`
		INSERT INTO backup_runs(`+runCols+`)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, r.ID, nullString(r.PolicyID), r.PolicyName, nullString(r.NodeID),
		string(r.TriggerKind), nullInt64(r.ScheduledFor), string(r.State),
		cancelReq, r.LeaseToken, nullInt64(r.StartedAt), nullInt64(r.FinishedAt),
		r.BytesWritten, r.ErrorCode, r.ErrorDetail, r.CreatedAt)
	if isUniqueConstraint(err) {
		return fault.New(fault.Conflict, "backup run already scheduled for this trigger instant")
	}
	return err
}

func (t *txn) GetBackupRun(id string) (dbackup.Run, bool, error) {
	r, err := scanBackupRun(t.tx.QueryRow(`SELECT `+runCols+` FROM backup_runs WHERE id=?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return dbackup.Run{}, false, nil
	}
	if err != nil {
		return dbackup.Run{}, false, err
	}
	return r, true, nil
}

func (t *txn) ListBackupRuns(policyID string, limit int) ([]dbackup.Run, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var (
		rows *sql.Rows
		err  error
	)
	if policyID != "" {
		rows, err = t.tx.Query(`SELECT `+runCols+` FROM backup_runs WHERE policy_id=? ORDER BY created_at DESC LIMIT ?`, policyID, limit)
	} else {
		rows, err = t.tx.Query(`SELECT `+runCols+` FROM backup_runs ORDER BY created_at DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []dbackup.Run{}
	for rows.Next() {
		r, err := scanBackupRun(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) ListActiveBackupRuns() ([]dbackup.Run, error) {
	rows, err := t.tx.Query(`SELECT ` + runCols + ` FROM backup_runs WHERE state IN ('pending','running') ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []dbackup.Run{}
	for rows.Next() {
		r, err := scanBackupRun(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (t *txn) TransitionBackupRun(id, leaseToken string, ev dbackup.RunEvent, patch port.RunPatch) (bool, error) {
	tr, err := dbackup.ResolveRunTransition(ev)
	if err != nil {
		return false, err
	}
	placeholders := make([]string, len(tr.From))
	args := make([]any, 0, 8+len(tr.From))
	args = append(args,
		string(tr.To),
		nullInt64(patch.StartedAt),
		nullInt64(patch.FinishedAt),
		patch.BytesWritten,
		patch.ErrorCode,
		redact.Line(patch.ErrorDetail),
		id,
		leaseToken,
	)
	for i, s := range tr.From {
		placeholders[i] = "?"
		args = append(args, string(s))
	}
	n, err := t.exec(`
		UPDATE backup_runs
		SET state=?, started_at=COALESCE(?, started_at), finished_at=COALESCE(?, finished_at),
		    bytes_written=?, error_code=?, error_detail=?
		WHERE id=? AND lease_token=? AND state IN (`+strings.Join(placeholders, ",")+")", args...)
	return n == 1, err
}

func (t *txn) RequestBackupRunCancel(id string) (bool, error) {
	n, err := t.exec(`UPDATE backup_runs SET cancel_requested=1 WHERE id=? AND state IN ('pending', 'running')`, id)
	return n == 1, err
}

// RecoverAllInflightBackupRuns unconditionally reaps every local pending/running
// backup run and clears all leases. Used on single-instance Hub startup so a fast
// restart (< leaseDuration) never leaves a policy lease deadlocked.
func (t *txn) RecoverAllInflightBackupRuns(now int64) ([]dbackup.Run, error) {
	rows, err := t.tx.Query(`
		SELECT ` + runCols + `
		FROM backup_runs
		WHERE state IN ('pending', 'running')
	`)
	if err != nil {
		return nil, err
	}
	var orphans []dbackup.Run
	for rows.Next() {
		r, err := scanBackupRun(rows.Scan)
		if err != nil {
			rows.Close()
			return nil, err
		}
		orphans = append(orphans, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range orphans {
		if _, err := t.tx.Exec(`
			UPDATE backup_runs SET state='interrupted', finished_at=?, error_code='interrupted', error_detail='recovered after restart'
			WHERE id=?
		`, now, orphans[i].ID); err != nil {
			return nil, err
		}
		orphans[i].State = dbackup.RunInterrupted
		v := now
		orphans[i].FinishedAt = &v
	}
	if _, err := t.tx.Exec(`DELETE FROM backup_leases`); err != nil {
		return nil, err
	}
	return orphans, nil
}

// RecoverOrphanBackupRuns reaps pending/running runs whose lease is missing or
// expired (leased_until <= now) and deletes any expired leases.
func (t *txn) RecoverOrphanBackupRuns(now int64) ([]dbackup.Run, error) {
	rows, err := t.tx.Query(`
		SELECT r.id, r.policy_id, r.policy_name, r.node_id, r.trigger_kind, r.scheduled_for,
		       r.state, r.cancel_requested, r.lease_token, r.started_at, r.finished_at,
		       r.bytes_written, r.error_code, r.error_detail, r.created_at
		FROM backup_runs r
		LEFT JOIN backup_leases l ON l.run_id = r.id
		WHERE r.state IN ('pending', 'running') AND (l.run_id IS NULL OR l.leased_until <= ?)
	`, now)
	if err != nil {
		return nil, err
	}
	var orphans []dbackup.Run
	for rows.Next() {
		r, err := scanBackupRun(rows.Scan)
		if err != nil {
			rows.Close()
			return nil, err
		}
		orphans = append(orphans, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range orphans {
		if _, err := t.tx.Exec(`
			UPDATE backup_runs SET state='interrupted', finished_at=?, error_code='interrupted', error_detail='recovered after lease expiry'
			WHERE id=?
		`, now, orphans[i].ID); err != nil {
			return nil, err
		}
		if _, err := t.tx.Exec(`DELETE FROM backup_leases WHERE run_id=?`, orphans[i].ID); err != nil {
			return nil, err
		}
		orphans[i].State = dbackup.RunInterrupted
		v := now
		orphans[i].FinishedAt = &v
	}
	if _, err := t.tx.Exec(`DELETE FROM backup_leases WHERE leased_until <= ?`, now); err != nil {
		return nil, err
	}
	return orphans, nil
}

func (t *txn) AcquireBackupLease(l dbackup.Lease) (bool, error) {
	_, err := t.tx.Exec(`
		INSERT INTO backup_leases(policy_id, run_id, lease_token, leased_until)
		VALUES(?, ?, ?, ?)
	`, l.PolicyID, l.RunID, l.LeaseToken, l.LeasedUntil)
	if isUniqueConstraint(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (t *txn) RenewBackupLease(policyID, leaseToken string, leasedUntil int64) (bool, error) {
	n, err := t.exec(`UPDATE backup_leases SET leased_until=? WHERE policy_id=? AND lease_token=?`, leasedUntil, policyID, leaseToken)
	return n == 1, err
}

func (t *txn) ReleaseBackupLease(policyID, leaseToken string) error {
	_, err := t.tx.Exec(`DELETE FROM backup_leases WHERE policy_id=? AND lease_token=?`, policyID, leaseToken)
	return err
}

const snapshotCols = `id, policy_id, target_id, run_id, object_key, manifest_key,
	manifest_sha256, prev_manifest_sha256, ciphertext_sha256, ciphertext_bytes,
	envelope_kind, recovery_key_fp, verify_state, verified_at, pinned,
	created_at, deleted_at, tombstone_key`

func scanBackupSnapshot(scan func(dest ...any) error) (dbackup.Snapshot, error) {
	var s dbackup.Snapshot
	var envKind, verState string
	var recFP, tombKey sql.NullString
	var verAt, delAt sql.NullInt64
	var pinned int
	err := scan(
		&s.ID, &s.PolicyID, &s.TargetID, &s.RunID, &s.ObjectKey, &s.ManifestKey,
		&s.ManifestSHA256, &s.PrevManifestSHA256, &s.CiphertextSHA256, &s.CiphertextBytes,
		&envKind, &recFP, &verState, &verAt, &pinned,
		&s.CreatedAt, &delAt, &tombKey,
	)
	if err != nil {
		return dbackup.Snapshot{}, err
	}
	s.EnvelopeKind = dbackup.EnvelopeKind(envKind)
	s.VerifyState = dbackup.VerifyState(verState)
	s.Pinned = pinned != 0
	if recFP.Valid {
		v := recFP.String
		s.RecoveryKeyFP = &v
	}
	if verAt.Valid {
		v := verAt.Int64
		s.VerifiedAt = &v
	}
	if delAt.Valid {
		v := delAt.Int64
		s.DeletedAt = &v
	}
	if tombKey.Valid {
		v := tombKey.String
		s.TombstoneKey = &v
	}
	return s, nil
}

func (t *txn) InsertBackupSnapshot(s dbackup.Snapshot) error {
	pinned := 0
	if s.Pinned {
		pinned = 1
	}
	_, err := t.tx.Exec(`
		INSERT INTO backup_snapshots(`+snapshotCols+`)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, s.ID, s.PolicyID, s.TargetID, s.RunID, s.ObjectKey, s.ManifestKey,
		s.ManifestSHA256, s.PrevManifestSHA256, s.CiphertextSHA256, s.CiphertextBytes,
		string(s.EnvelopeKind), nullString(s.RecoveryKeyFP), string(s.VerifyState),
		nullInt64(s.VerifiedAt), pinned, s.CreatedAt, nullInt64(s.DeletedAt), nullString(s.TombstoneKey))
	if isUniqueConstraint(err) {
		return fault.New(fault.Conflict, "backup snapshot %q already exists", s.ID)
	}
	return err
}

func (t *txn) GetBackupSnapshot(id string) (dbackup.Snapshot, bool, error) {
	s, err := scanBackupSnapshot(t.tx.QueryRow(`SELECT `+snapshotCols+` FROM backup_snapshots WHERE id=?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return dbackup.Snapshot{}, false, nil
	}
	if err != nil {
		return dbackup.Snapshot{}, false, err
	}
	return s, true, nil
}

func (t *txn) ListBackupSnapshots(policyID string, includeDeleted bool) ([]dbackup.Snapshot, error) {
	q := `SELECT ` + snapshotCols + ` FROM backup_snapshots WHERE 1=1`
	var args []any
	if policyID != "" {
		q += ` AND policy_id=?`
		args = append(args, policyID)
	}
	if !includeDeleted {
		q += ` AND deleted_at IS NULL`
	}
	q += ` ORDER BY created_at DESC`
	rows, err := t.tx.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []dbackup.Snapshot{}
	for rows.Next() {
		s, err := scanBackupSnapshot(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (t *txn) TransitionBackupSnapshotVerify(id string, to dbackup.VerifyState, verifiedAt int64) (bool, error) {
	preds, err := dbackup.ValidVerifyPredecessors(to)
	if err != nil {
		return false, err
	}
	placeholders := make([]string, len(preds))
	args := make([]any, 0, 3+len(preds))
	args = append(args, string(to), verifiedAt, id)
	for i, s := range preds {
		placeholders[i] = "?"
		args = append(args, string(s))
	}
	n, err := t.exec(
		`UPDATE backup_snapshots SET verify_state=?, verified_at=? WHERE id=? AND deleted_at IS NULL AND verify_state IN (`+strings.Join(placeholders, ",")+")",
		args...,
	)
	return n == 1, err
}

func (t *txn) SetBackupSnapshotPinned(id string, pinned bool) error {
	p := 0
	if pinned {
		p = 1
	}
	n, err := t.exec(`UPDATE backup_snapshots SET pinned=? WHERE id=? AND deleted_at IS NULL`, p, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.New(fault.NotFound, "backup snapshot %q not found", id)
	}
	return nil
}

func (t *txn) MarkBackupSnapshotDeleted(id string, deletedAt int64, tombstoneKey string) error {
	if tombstoneKey == "" {
		return fmt.Errorf("tombstone key is required when marking snapshot deleted")
	}
	n, err := t.exec(`UPDATE backup_snapshots SET deleted_at=?, tombstone_key=? WHERE id=? AND deleted_at IS NULL`,
		deletedAt, tombstoneKey, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return fault.New(fault.NotFound, "backup snapshot %q not found or already deleted", id)
	}
	return nil
}

func (t *txn) ClearBackupSnapshotTombstone(id string) error {
	_, err := t.exec(`UPDATE backup_snapshots SET tombstone_key=NULL WHERE id=? AND deleted_at IS NOT NULL`, id)
	return err
}

func nullString(s *string) sql.NullString {
	if s == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: *s, Valid: true}
}

func nullInt64(v *int64) sql.NullInt64 {
	if v == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: *v, Valid: true}
}
