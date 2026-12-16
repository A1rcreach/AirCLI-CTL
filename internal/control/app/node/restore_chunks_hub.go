package node

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

func restoreChunksReady(r Repo, jobID string) (ready bool, parts [][]byte, err error) {
	total, parts, err := r.RestoreChunks(jobID)
	if err != nil || total <= 0 {
		return false, nil, err
	}
	if parts == nil || len(parts) != total {
		return false, nil, nil
	}
	for _, p := range parts {
		if p == nil {
			return false, nil, nil
		}
	}
	return true, parts, nil
}

func assembleChunks(parts [][]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func (m *Module) onRestoreFetchReport(r Repo, jobID string, p *api.NodeWorkReportParams, now int64) error {
	j, ok, err := r.RestoreGet(jobID)
	if err != nil {
		return err
	}
	if !ok {
		return fault.New(fault.NotFound, "restore %s not found", jobID)
	}
	if terminal(j.Phase) {
		return nil
	}
	if !p.OK {
		j.Phase = dn.PhaseFailed
		j.Error = p.Error
		j.UpdatedAt = now
		_ = r.DeleteRestoreChunks(jobID)
		return r.RestorePut(j)
	}
	raw, err := base64.StdEncoding.DecodeString(p.PayloadJSON)
	if err != nil {
		return fault.New(fault.Invalid, "archive payload must be base64")
	}
	total := p.ChunkTotal
	index := p.ChunkIndex
	if total <= 0 {
		// legacy single-shot full payload
		if sha256hex.Sum(raw) != j.ContentSHA256 {
			j.Phase = dn.PhaseFailed
			j.Error = "content hash mismatch"
			j.UpdatedAt = now
			return r.RestorePut(j)
		}
		if err := r.PutRestoreChunk(jobID, 0, 1, raw); err != nil {
			return err
		}
		total, index = 1, 0
	} else {
		if err := r.PutRestoreChunk(jobID, index, total, raw); err != nil {
			return err
		}
	}
	ready, parts, err := restoreChunksReady(r, jobID)
	if err != nil {
		return err
	}
	if !ready {
		j.UpdatedAt = now
		return r.RestorePut(j)
	}
	assembled := assembleChunks(parts)
	if sha256hex.Sum(assembled) != j.ContentSHA256 {
		j.Phase = dn.PhaseFailed
		j.Error = "content hash mismatch"
		j.UpdatedAt = now
		_ = r.DeleteRestoreChunks(jobID)
		return r.RestorePut(j)
	}
	j.PayloadJSON = "chunked"
	j.Phase = dn.PhasePrepared
	j.UpdatedAt = now
	if len(j.TargetResults) == 0 {
		j.TargetResults = dn.InitTargetResults([]string{j.TargetNodeID}, now)
	}
	return r.RestorePut(j)
}

func (m *Module) onRestoreApplyReport(r Repo, j dn.RestoreJob, p *api.NodeWorkReportParams, now int64) error {
	if terminal(j.Phase) {
		return nil
	}
	if !p.OK {
		j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{NodeID: p.NodeID, Phase: dn.TargetFailed, Error: p.Error, UpdatedAt: now})
		j.Phase = dn.PhaseFailed
		j.Error = p.Error
		if j.Error == "" {
			j.Error = "target restore failed"
		}
		j.UpdatedAt = now
		_ = r.DeleteRestoreChunks(j.ID)
		return r.RestorePut(j)
	}
	total := p.ChunkTotal
	next := p.ChunkIndex + 1
	if total <= 0 {
		// single-shot apply completed
		j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{NodeID: p.NodeID, Phase: dn.TargetApplied, UpdatedAt: now})
		j.Phase = dn.PhaseSucceeded
		j.Error = ""
		j.PayloadJSON = ""
		j.UpdatedAt = now
		_ = r.DeleteRestoreChunks(j.ID)
		return r.RestorePut(j)
	}
	if next >= total {
		j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{NodeID: p.NodeID, Phase: dn.TargetApplied, UpdatedAt: now})
		j.Phase = dn.PhaseSucceeded
		j.Error = ""
		j.PayloadJSON = ""
		j.UpdatedAt = now
		_ = r.DeleteRestoreChunks(j.ID)
		return r.RestorePut(j)
	}
	j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{
		NodeID: p.NodeID, Phase: dn.TargetPending, Error: fmt.Sprintf("next:%d", next), UpdatedAt: now,
	})
	j.Phase = dn.PhaseCommitting
	j.UpdatedAt = now
	return r.RestorePut(j)
}

func applyNextIndex(tr dn.TargetResult) int {
	if tr.Phase == dn.TargetApplied || tr.Phase == dn.TargetFailed {
		return -1
	}
	if strings.HasPrefix(tr.Error, "next:") {
		n, _ := strconv.Atoi(strings.TrimPrefix(tr.Error, "next:"))
		return n
	}
	return 0
}
