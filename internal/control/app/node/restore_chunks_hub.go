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

type restoreStage struct {
	total int
	parts map[int][]byte
}

func (m *Module) putRestoreChunk(jobID string, index, total int, data []byte) {
	m.restoreMu.Lock()
	defer m.restoreMu.Unlock()
	if m.restoreStages == nil {
		m.restoreStages = map[string]*restoreStage{}
	}
	st, ok := m.restoreStages[jobID]
	if !ok {
		st = &restoreStage{total: total, parts: map[int][]byte{}}
		m.restoreStages[jobID] = st
	}
	st.total = total
	st.parts[index] = append([]byte(nil), data...)
}

func (m *Module) restoreChunksReady(jobID string) (ready bool, parts [][]byte) {
	m.restoreMu.Lock()
	defer m.restoreMu.Unlock()
	st, ok := m.restoreStages[jobID]
	if !ok || st.total <= 0 || len(st.parts) != st.total {
		return false, nil
	}
	out := make([][]byte, st.total)
	for i := 0; i < st.total; i++ {
		p, exists := st.parts[i]
		if !exists {
			return false, nil
		}
		out[i] = p
	}
	return true, out
}

func (m *Module) deleteRestoreChunks(jobID string) {
	m.restoreMu.Lock()
	delete(m.restoreStages, jobID)
	m.restoreMu.Unlock()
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
		m.deleteRestoreChunks(jobID)
		return r.RestorePut(j)
	}
	raw, err := base64.StdEncoding.DecodeString(p.PayloadJSON)
	if err != nil {
		return fault.New(fault.Invalid, "archive payload must be base64")
	}
	total := p.ChunkTotal
	index := p.ChunkIndex
	if total <= 0 {
		// single-shot full payload
		if sha256hex.Sum(raw) != j.ContentSHA256 {
			j.Phase = dn.PhaseFailed
			j.Error = "content hash mismatch"
			j.UpdatedAt = now
			return r.RestorePut(j)
		}
		m.putRestoreChunk(jobID, 0, 1, raw)
		total, index = 1, 0
	} else {
		m.putRestoreChunk(jobID, index, total, raw)
	}
	ready, parts := m.restoreChunksReady(jobID)
	if !ready {
		j.UpdatedAt = now
		return r.RestorePut(j)
	}
	assembled := assembleChunks(parts)
	if sha256hex.Sum(assembled) != j.ContentSHA256 {
		j.Phase = dn.PhaseFailed
		j.Error = "content hash mismatch"
		j.UpdatedAt = now
		m.deleteRestoreChunks(jobID)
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
	if j.Phase == dn.PhaseCancelled {
		if p.OK {
			// Late apply rewrote staged material after cancel — re-arm abort cleanup.
			j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{NodeID: p.NodeID, Phase: dn.TargetStaged, UpdatedAt: now})
			j.UpdatedAt = now
			return r.RestorePut(j)
		}
		return nil
	}
	if terminal(j.Phase) {
		return nil
	}
	if !p.OK {
		// Staging failed: terminal for this attempt. Archive/sidecar on the target
		// are removed by the host abort path; hub drops transfer chunks.
		j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{NodeID: p.NodeID, Phase: dn.TargetFailed, Error: p.Error, UpdatedAt: now})
		j.Phase = dn.PhaseFailed
		j.Error = p.Error
		if j.Error == "" {
			j.Error = "target stage failed"
		}
		j.UpdatedAt = now
		m.deleteRestoreChunks(j.ID)
		return r.RestorePut(j)
	}
	total := p.ChunkTotal
	next := p.ChunkIndex + 1
	staged := func() error {
		// Archive + remaps sidecar are on the target; wait for service.restore confirm.
		j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{NodeID: p.NodeID, Phase: dn.TargetStaged, UpdatedAt: now})
		j.Phase = dn.PhaseCommitting
		j.Error = ""
		j.PayloadJSON = ""
		j.UpdatedAt = now
		m.deleteRestoreChunks(j.ID)
		return r.RestorePut(j)
	}
	if total <= 0 {
		return staged()
	}
	if next >= total {
		return staged()
	}
	j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{
		NodeID: p.NodeID, Phase: dn.TargetPending, Error: fmt.Sprintf("next:%d", next), UpdatedAt: now,
	})
	j.Phase = dn.PhaseCommitting
	j.UpdatedAt = now
	return r.RestorePut(j)
}

// onRestoreConfirmReport records admin service.restore (with staged remaps sidecar)
// on the target. Success → applied / maybe succeeded. Failure keeps staged so the
// admin can retry; archive and remaps sidecar remain on the target.
func (m *Module) onRestoreConfirmReport(r Repo, j dn.RestoreJob, p *api.NodeWorkReportParams, now int64) error {
	if terminal(j.Phase) {
		return nil
	}
	if p.NodeID != j.TargetNodeID {
		return fault.New(fault.Denied, "confirm node_id is not the restore target")
	}
	var cur dn.TargetPhase
	for _, tr := range j.TargetResults {
		if tr.NodeID == p.NodeID {
			cur = tr.Phase
			break
		}
	}
	if cur != dn.TargetStaged {
		// Already applied/failed, or never staged — ignore duplicate confirms.
		if cur == dn.TargetApplied {
			return nil
		}
		return fault.New(fault.Conflict, "restore target is not staged for confirm")
	}
	if !p.OK {
		j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{
			NodeID: p.NodeID, Phase: dn.TargetStaged, Error: p.Error, UpdatedAt: now,
		})
		j.Phase = dn.PhaseCommitting
		j.Error = p.Error
		if j.Error == "" {
			j.Error = "restore confirm failed"
		}
		j.UpdatedAt = now
		return r.RestorePut(j)
	}
	j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{NodeID: p.NodeID, Phase: dn.TargetApplied, UpdatedAt: now})
	j.UpdatedAt = now
	j.Error = ""
	if dn.AllTargetsApplied([]string{j.TargetNodeID}, j.TargetResults) {
		j.Phase = dn.PhaseSucceeded
	} else {
		j.Phase = dn.PhaseCommitting
	}
	return r.RestorePut(j)
}

// onRestoreAbortReport records that the target removed staged archive/sidecar after cancel.
func (m *Module) onRestoreAbortReport(r Repo, j dn.RestoreJob, p *api.NodeWorkReportParams, now int64) error {
	if j.Phase != dn.PhaseCancelled {
		// Only cancelled jobs expect abort cleanup.
		if terminal(j.Phase) {
			return nil
		}
		return fault.New(fault.Conflict, "restore is not cancelled")
	}
	if p.NodeID != j.TargetNodeID {
		return fault.New(fault.Denied, "abort node_id is not the restore target")
	}
	if !p.OK {
		// Keep staged/pending so hub can re-offer abort work.
		j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{
			NodeID: p.NodeID, Phase: dn.TargetStaged, Error: p.Error, UpdatedAt: now,
		})
		j.UpdatedAt = now
		return r.RestorePut(j)
	}
	j.TargetResults = dn.UpsertTargetResult(j.TargetResults, dn.TargetResult{
		NodeID: p.NodeID, Phase: dn.TargetFailed, Error: "cancelled", UpdatedAt: now,
	})
	j.UpdatedAt = now
	return r.RestorePut(j)
}

func applyNextIndex(tr dn.TargetResult) int {
	if tr.Phase == dn.TargetApplied || tr.Phase == dn.TargetFailed || tr.Phase == dn.TargetStaged {
		return -1
	}
	if strings.HasPrefix(tr.Error, "next:") {
		n, _ := strconv.Atoi(strings.TrimPrefix(tr.Error, "next:"))
		return n
	}
	return 0
}
