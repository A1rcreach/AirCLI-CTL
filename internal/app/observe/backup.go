package observe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

func archiveFileName(name string) error {
	if name == "" || path.Base(name) != name || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".tar.gz") || len(name) > 200 {
		return fault.User(fault.Invalid, "err.detail.docker.is_not_an_archive_file_name", map[string]string{"name": fmt.Sprint(name)}, "%q is not an archive file name", name)
	}
	return nil
}

func (m *Module) backupPath(service, archive string) (string, error) {
	if err := validate.ServiceName(service); err != nil {
		return "", err
	}
	if err := archiveFileName(archive); err != nil {
		return "", err
	}
	if m.Host.ServiceBackups == "" {
		return "", fault.User(fault.Unsupported, "err.detail.docker.host_agent_archive_directory", nil, "the host agent has no archive directory")
	}
	if m.Files == nil {
		return "", fault.User(fault.Internal, "err.detail.service.files_not_configured", nil, "files not configured")
	}
	return path.Join(m.Host.ServiceBackups, service, archive), nil
}

func (m *Module) opsGID() (int, error) {
	if m.Directory == nil || m.Host.OpsGroup == "" {
		return 0, nil
	}
	g, err := m.Directory.Group(m.Host.OpsGroup)
	if err != nil {
		return 0, err
	}
	return int(g.GID), nil
}

func (m *Module) ensureBackupDirs(service string) (opsGID int, err error) {
	opsGID, err = m.opsGID()
	if err != nil {
		return 0, err
	}
	dir := path.Join(m.Host.ServiceBackups, service)
	for _, d := range []string{m.Host.ServiceBackups, dir} {
		if err := m.Files.EnsureDir(d, layout.ServiceBackupsMode, 0, opsGID); err != nil {
			return 0, err
		}
	}
	return opsGID, nil
}

func remapsSidecar(archive string) string { return archive + ".remaps.json" }

func partialName(archive string) string { return "." + archive + ".partial" }

func (m *Module) backupRead(c *module.Call) (any, error) {
	p := c.Params.(*api.StateBackupReadParams)
	abs, err := m.backupPath(p.Service, p.Archive)
	if err != nil {
		return nil, err
	}
	st, err := m.Files.Stat(abs)
	if err != nil {
		return nil, err
	}
	limit := p.Limit
	if limit <= 0 {
		limit = api.ArchiveChunkBytes
	}
	if limit > api.ArchiveChunkBytes {
		limit = api.ArchiveChunkBytes
	}
	b, _, err := m.Files.ReadFileRange(abs, p.Offset, limit)
	if err != nil {
		return nil, err
	}
	return api.StateBackupReadResult{Data: b, Size: st.Size, Offset: p.Offset}, nil
}

func (m *Module) backupStage(c *module.Call) (any, error) {
	p := c.Params.(*api.StateBackupStageParams)
	if len(p.Data) == 0 {
		return nil, fault.User(fault.Invalid, "err.detail.service.archive_data_required", nil, "archive data required")
	}
	if len(p.Data) > api.ArchiveChunkBytes {
		return nil, fault.User(fault.Invalid, "err.detail.service.archive_larger_bytes_use_state_backup", map[string]string{"value": fmt.Sprint(api.ArchiveChunkBytes)}, "archive larger than %d bytes: use state.backup.stage.chunk", api.ArchiveChunkBytes)
	}
	abs, err := m.backupPath(p.Service, p.Archive)
	if err != nil {
		return nil, err
	}
	opsGID, err := m.ensureBackupDirs(p.Service)
	if err != nil {
		return nil, err
	}
	if err := m.Files.WriteFile(abs, p.Data, layout.ArchiveMode, 0, opsGID); err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

func (m *Module) backupStageChunk(c *module.Call) (any, error) {
	p := c.Params.(*api.StateBackupStageChunkParams)
	if p.Total <= 0 || p.Index < 0 || p.Index >= p.Total {
		return nil, fault.User(fault.Invalid, "err.detail.service.invalid_chunk_index_total", nil, "invalid chunk index/total")
	}
	if len(p.Data) > api.ArchiveChunkBytes {
		return nil, fault.User(fault.SafetyCheck, "err.detail.service.chunk_larger_than_bytes", map[string]string{"value": fmt.Sprint(api.ArchiveChunkBytes)}, "chunk larger than %d bytes", api.ArchiveChunkBytes)
	}
	abs, err := m.backupPath(p.Service, p.Archive)
	if err != nil {
		return nil, err
	}
	opsGID, err := m.ensureBackupDirs(p.Service)
	if err != nil {
		return nil, err
	}
	dir := path.Join(m.Host.ServiceBackups, p.Service)
	partial := path.Join(dir, partialName(p.Archive))
	sidecar := path.Join(dir, remapsSidecar(p.Archive))

	abort := func() {
		_ = m.Files.Remove(partial)
		_ = m.Files.Remove(sidecar)
	}

	if p.Index == 0 {
		_ = m.Files.Remove(partial)
		_ = m.Files.Remove(sidecar)
		if len(p.RemapsJSON) > 0 {
			if !json.Valid(p.RemapsJSON) {
				return nil, fault.User(fault.Invalid, "err.detail.service.remaps_json_must_be_json", nil, "remaps_json must be JSON")
			}
			if err := m.Files.WriteFile(sidecar, p.RemapsJSON, layout.ArchiveMode, 0, opsGID); err != nil {
				return nil, err
			}
		}
		if err := m.Files.WriteFile(partial, p.Data, layout.ArchiveMode, 0, opsGID); err != nil {
			abort()
			return nil, err
		}
	} else {
		ok, err := m.Files.Exists(partial)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fault.User(fault.Conflict, "err.detail.service.missing_partial_archive_for_chunk", map[string]string{"chunk": fmt.Sprint(p.Index)}, "missing partial archive for chunk %d", p.Index)
		}
		if err := m.Files.AppendFile(partial, p.Data); err != nil {
			abort()
			return nil, err
		}
	}

	if p.Index != p.Total-1 {
		return api.OpResult{}, nil
	}
	if p.ContentSHA256 == "" {
		abort()
		return nil, fault.User(fault.Invalid, "err.detail.service.content_sha256_required_on_final_chunk", nil, "content_sha256 required on final chunk")
	}
	st, err := m.Files.Stat(partial)
	if err != nil {
		abort()
		return nil, err
	}
	sum := sha256.New()
	var off int64
	for off < st.Size {
		n := int64(api.ArchiveChunkBytes)
		if off+n > st.Size {
			n = st.Size - off
		}
		b, _, err := m.Files.ReadFileRange(partial, off, n)
		if err != nil {
			abort()
			return nil, err
		}
		_, _ = sum.Write(b)
		off += int64(len(b))
	}
	if hex.EncodeToString(sum.Sum(nil)) != p.ContentSHA256 {
		abort()
		return nil, fault.User(fault.SafetyCheck, "err.detail.service.assembled_archive_content_hash_mismatch", nil, "assembled archive content hash mismatch")
	}
	_ = m.Files.Remove(abs)
	if err := m.Files.SetOwnerMode(partial, layout.ArchiveMode, 0, opsGID); err != nil {
		abort()
		return nil, err
	}
	if err := m.Files.Rename(partial, abs); err != nil {
		abort()
		return nil, err
	}
	return api.OpResult{}, nil
}

func (m *Module) backupRemove(c *module.Call) (any, error) {
	p := c.Params.(*api.StateBackupRemoveParams)
	abs, err := m.backupPath(p.Service, p.Archive)
	if err != nil {
		return nil, err
	}
	if m.Files == nil {
		return nil, fault.User(fault.Internal, "err.detail.service.files_not_configured", nil, "files not configured")
	}
	partial := path.Join(path.Dir(abs), partialName(p.Archive))
	for _, f := range []string{abs, abs + ".remaps.json", partial} {
		if err := m.Files.Remove(f); err != nil {
			return nil, err
		}
	}
	for _, f := range []string{abs, abs + ".remaps.json", partial} {
		ok, err := m.Files.Exists(f)
		if err != nil {
			return nil, err
		}
		if ok {
			return nil, fault.User(fault.Internal, "err.detail.service.staged_archive_still_present_after_remove", map[string]string{"name": fmt.Sprint(f)}, "staged archive still present after remove: %s", f)
		}
	}
	return api.OpResult{}, nil
}
