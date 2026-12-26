package backup

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

// runStartHostCap declares the host runtime capability required on the Hub
// before backup.run.start executes. Only Hub-local service_docker policies
// invoke the local Docker daemon; hub_control, service_systemd_dir, host_paths,
// and remote Spoke policies need no local runtime engine gate on the Hub.
func (m *Module) runStartHostCap(ctx context.Context, _ *module.Call, p *api.BackupRunStartParams) (string, error) {
	if m.Store == nil || p.PolicyID == "" {
		return "", nil
	}
	var (
		pol dbackup.Policy
		ok  bool
	)
	if err := m.Store.Read(ctx, func(r port.BackupRepo) error {
		var err error
		pol, ok, err = r.GetBackupPolicy(p.PolicyID)
		return err
	}); err != nil || !ok {
		return "", err
	}
	if pol.SourceKind == dbackup.SourceServiceDocker && dbackup.IsHubLocalPolicy(pol, m.hubNodeID()) {
		return runtimes.Docker, nil
	}
	return "", nil
}
