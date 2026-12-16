package node

import (
	"context"
	"encoding/base64"
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// WorkReport is one session work report the spoke will send.
type WorkReport struct {
	OK            bool
	Error         string
	PayloadJSON   string
	PayloadSHA256 string
	ChunkIndex    int
	ChunkTotal    int
}

// ExecuteWorkReports runs work and may return several chunked reports
// (restore fetch/apply), mirroring monitor.scanned_chunk paging.
func (m *Module) ExecuteWorkReports(ctx context.Context, item api.NodeWorkItem) []WorkReport {
	switch dn.WorkKind(item.Kind) {
	case dn.WorkRestoreFetch:
		return m.execRestoreFetchChunks(ctx, item)
	case dn.WorkRestoreApply:
		return []WorkReport{m.execRestoreApplyChunk(ctx, item)}
	default:
		ok, payload, sha, errMsg := m.ExecuteWork(ctx, item)
		return []WorkReport{{OK: ok, Error: errMsg, PayloadJSON: payload, PayloadSHA256: sha}}
	}
}

func (m *Module) execRestoreFetchChunks(ctx context.Context, item api.NodeWorkItem) []WorkReport {
	if m.Archives == nil {
		return []WorkReport{{Error: "archive store not configured"}}
	}
	var meta dn.RestoreMeta
	if err := json.Unmarshal([]byte(item.MetaJSON), &meta); err != nil {
		return []WorkReport{{Error: err.Error()}}
	}
	raw, err := m.Archives.ReadArchive(ctx, meta.ServiceName, meta.Archive)
	if err != nil {
		return []WorkReport{{Error: err.Error()}}
	}
	if sha256hex.Sum(raw) != meta.ContentSHA256 {
		return []WorkReport{{Error: "content hash mismatch"}}
	}
	total := (len(raw) + api.ArchiveChunkBytes - 1) / api.ArchiveChunkBytes
	if total == 0 {
		total = 1
	}
	out := make([]WorkReport, 0, total)
	for i := 0; i < total; i++ {
		start := i * api.ArchiveChunkBytes
		end := start + api.ArchiveChunkBytes
		if end > len(raw) {
			end = len(raw)
		}
		enc := base64.StdEncoding.EncodeToString(raw[start:end])
		out = append(out, WorkReport{
			OK: true, PayloadJSON: enc, PayloadSHA256: sha256hex.Sum([]byte(enc)),
			ChunkIndex: i, ChunkTotal: total,
		})
	}
	return out
}

func (m *Module) execRestoreApplyChunk(ctx context.Context, item api.NodeWorkItem) WorkReport {
	if m.Archives == nil {
		return WorkReport{Error: "archive store not configured"}
	}
	var meta dn.RestoreMeta
	if err := json.Unmarshal([]byte(item.MetaJSON), &meta); err != nil {
		return WorkReport{Error: err.Error()}
	}
	if err := dn.RequireRestoreRemaps(meta.Remaps); err != nil {
		return WorkReport{Error: err.Error()}
	}
	raw, err := base64.StdEncoding.DecodeString(item.PayloadJSON)
	if err != nil {
		return WorkReport{Error: "archive payload must be base64"}
	}
	total := item.ChunkTotal
	index := item.ChunkIndex
	if total <= 0 {
		// Single-shot apply of a full archive (tests / tiny payloads).
		if sha256hex.Sum(raw) != meta.ContentSHA256 {
			return WorkReport{Error: "content hash mismatch"}
		}
		if err := m.Archives.StageRestore(ctx, meta.ServiceName, meta.Archive, raw, meta.Remaps, firstNonEmpty(meta.JobID, item.JobID)); err != nil {
			return WorkReport{Error: err.Error()}
		}
		return WorkReport{OK: true}
	}
	sha := ""
	if index == total-1 {
		sha = meta.ContentSHA256
	}
	if err := m.Archives.StageRestoreChunk(ctx, meta.ServiceName, meta.Archive, index, total, raw, meta.Remaps, sha, firstNonEmpty(meta.JobID, item.JobID)); err != nil {
		return WorkReport{Error: err.Error()}
	}
	return WorkReport{OK: true, ChunkIndex: index, ChunkTotal: total}
}


func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
