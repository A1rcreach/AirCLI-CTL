package backup

import (
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

func targetToAPI(tg dbackup.Target) api.BackupTargetInfo {
	return api.BackupTargetInfo{
		ID:                tg.ID,
		Name:              tg.Name,
		Kind:              string(tg.Kind),
		NodeID:            tg.NodeID,
		Config:            json.RawMessage(tg.ConfigJSON),
		SecretSet:         len(tg.SecretSealed) > 0,
		TargetKeySet:      len(tg.TargetKeySealed) > 0,
		TransferMode:      string(tg.TransferMode),
		NetworkScope:      string(tg.NetworkScope),
		ConditionalCreate: string(tg.ConditionalCreate),
		RetentionLock:     json.RawMessage(tg.RetentionLockJSON),
		Enabled:           tg.Enabled,
		ProbeState:        string(tg.ProbeState),
		ProbeDetail:       tg.ProbeDetail,
		ProbedAt:          tg.ProbedAt,
		CreatedBy:         tg.CreatedBy,
		CreatedAt:         tg.CreatedAt,
		UpdatedAt:         tg.UpdatedAt,
	}
}

func policyToAPI(p dbackup.Policy) api.BackupPolicyInfo {
	return api.BackupPolicyInfo{
		ID:                    p.ID,
		Name:                  p.Name,
		SourceKind:            string(p.SourceKind),
		NodeID:                p.NodeID,
		SourceSpec:            json.RawMessage(p.SourceSpecJSON),
		TargetID:              p.TargetID,
		ScheduleExpr:          p.ScheduleExpr,
		Timezone:              p.Timezone,
		MisfirePolicy:         string(p.MisfirePolicy),
		Retention:             json.RawMessage(p.RetentionJSON),
		VerifyScheduleExpr:    p.VerifyScheduleExpr,
		RestoreDrillDays:      p.RestoreDrillDays,
		FailureAlertThreshold: p.FailureAlertThreshold,
		Enabled:               p.Enabled,
		NextRunAt:             p.NextRunAt,
		NextVerifyAt:          p.NextVerifyAt,
		LastRunAt:             p.LastRunAt,
		ConsecutiveFailures:   p.ConsecutiveFailures,
		ChainHeadSHA256:       p.ChainHeadSHA256,
		CreatedBy:             p.CreatedBy,
		CreatedAt:             p.CreatedAt,
		UpdatedAt:             p.UpdatedAt,
	}
}

func runToAPI(r dbackup.Run) api.BackupRunInfo {
	return api.BackupRunInfo{
		ID:              r.ID,
		PolicyID:        r.PolicyID,
		PolicyName:      r.PolicyName,
		NodeID:          r.NodeID,
		TriggerKind:     string(r.TriggerKind),
		ScheduledFor:    r.ScheduledFor,
		State:           string(r.State),
		CancelRequested: r.CancelRequested,
		StartedAt:       r.StartedAt,
		FinishedAt:      r.FinishedAt,
		BytesWritten:    r.BytesWritten,
		ErrorCode:       r.ErrorCode,
		ErrorDetail:     r.ErrorDetail,
		CreatedAt:       r.CreatedAt,
	}
}

func snapshotToAPI(s dbackup.Snapshot) api.BackupSnapshotInfo {
	return api.BackupSnapshotInfo{
		ID:                 s.ID,
		PolicyID:           s.PolicyID,
		TargetID:           s.TargetID,
		RunID:              s.RunID,
		ObjectKey:          s.ObjectKey,
		ManifestKey:        s.ManifestKey,
		ManifestSHA256:     s.ManifestSHA256,
		PrevManifestSHA256: s.PrevManifestSHA256,
		CiphertextSHA256:   s.CiphertextSHA256,
		CiphertextBytes:    s.CiphertextBytes,
		EnvelopeKind:       string(s.EnvelopeKind),
		RecoveryKeyFP:      s.RecoveryKeyFP,
		VerifyState:        string(s.VerifyState),
		VerifiedAt:         s.VerifiedAt,
		Pinned:             s.Pinned,
		CreatedAt:          s.CreatedAt,
		DeletedAt:          s.DeletedAt,
		TombstoneKey:       s.TombstoneKey,
	}
}

func fingerprintPub(pub []byte) string {
	buf := make([]byte, 0, len("aircreach-recovery-fp")+len(pub))
	buf = append(buf, "aircreach-recovery-fp"...)
	buf = append(buf, pub...)
	return sha256hex.Sum(buf)[:16]
}
