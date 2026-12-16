package observe

import (
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// MaxBackupTransfer bounds one archive over the control↔host link
// (must fit in api.MaxFrame after JSON/base64 wrapping).
const MaxBackupTransfer = 3 << 20

func archiveFileName(name string) error {
	if name == "" || path.Base(name) != name || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".tar.gz") || len(name) > 200 {
		return fault.New(fault.Invalid, "%q is not an archive file name", name)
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
	if m.Host.Backups == "" {
		return "", fault.New(fault.Unsupported, "the host agent has no archive directory")
	}
	if m.Files == nil {
		return "", fault.New(fault.Internal, "files not configured")
	}
	return path.Join(m.Host.Backups, service, archive), nil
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

func (m *Module) backupRead(c *module.Call) (any, error) {
	p := c.Params.(*api.StateBackupReadParams)
	abs, err := m.backupPath(p.Service, p.Archive)
	if err != nil {
		return nil, err
	}
	b, _, err := m.Files.ReadFile(abs, MaxBackupTransfer+1)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBackupTransfer {
		return nil, fault.New(fault.SafetyCheck, "archive larger than %d bytes", MaxBackupTransfer)
	}
	return api.StateBackupReadResult{Data: b}, nil
}

func (m *Module) backupStage(c *module.Call) (any, error) {
	p := c.Params.(*api.StateBackupStageParams)
	abs, err := m.backupPath(p.Service, p.Archive)
	if err != nil {
		return nil, err
	}
	if len(p.Data) == 0 {
		return nil, fault.New(fault.Invalid, "archive data required")
	}
	if len(p.Data) > MaxBackupTransfer {
		return nil, fault.New(fault.SafetyCheck, "archive larger than %d bytes", MaxBackupTransfer)
	}
	opsGID, err := m.opsGID()
	if err != nil {
		return nil, err
	}
	dir := path.Join(m.Host.Backups, p.Service)
	for _, d := range []string{m.Host.Backups, dir} {
		if err := m.Files.EnsureDir(d, layout.BackupsMode, 0, opsGID); err != nil {
			return nil, err
		}
	}
	if err := m.Files.WriteFile(abs, p.Data, layout.ArchiveMode, 0, opsGID); err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}
