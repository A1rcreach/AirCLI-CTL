// Package nohup is the observe-only backend for processes started outside
// any service manager (nohup, screen, a shell loop). It finds them in
// /proc by executable path; every write capability is unsupported.
package nohup

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/unit"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/procfs"
)

// Backend implements port.Backend for nohup processes.
type Backend struct {
	Root string      // managed root (service directories)
	Proc procfs.Proc // the /proc to read
	// Names maps uids and gids to names for the observation (optional).
	UserName, GroupName func(id uint32) string
}

var _ port.Backend = (*Backend)(nil)

func (b *Backend) Kind() service.BackendKind { return service.BackendNohup }

func (b *Backend) Caps() port.BackendCaps { return port.BackendCaps{Observe: true} }

func unsupported(what string) error {
	return fmt.Errorf("nohup services are observe-only: %s: %w", what, fault.Unsupported)
}

func (b *Backend) Render(service.Spec, unit.Options) (port.Artifact, error) {
	return port.Artifact{}, unsupported("render")
}
func (b *Backend) Verify(context.Context, port.Artifact) error  { return unsupported("verify") }
func (b *Backend) Install(context.Context, port.Artifact) error { return unsupported("install") }
func (b *Backend) Remove(context.Context, string) error         { return unsupported("remove") }
func (b *Backend) Start(context.Context, string) (port.JobResult, error) {
	return "", unsupported("start")
}
func (b *Backend) Stop(context.Context, string) (port.JobResult, error) {
	return "", unsupported("stop")
}
func (b *Backend) Restart(context.Context, string) (port.JobResult, error) {
	return "", unsupported("restart")
}
func (b *Backend) Reload(context.Context, string) (port.JobResult, error) {
	return "", unsupported("reload")
}
func (b *Backend) SetEnabled(context.Context, string, bool) error { return unsupported("enable") }
func (b *Backend) ReadArtifact(context.Context, string) (port.Original, error) {
	return port.Original{}, unsupported("read artifact")
}
func (b *Backend) Restore(context.Context, port.Original) error { return unsupported("restore") }
func (b *Backend) Logs(context.Context, string, int) ([]string, error) {
	return nil, unsupported("logs")
}

// Observe finds the service's process: an executable inside the service
// directory or one of its monitored paths, or exactly Exec.Argv[0].
func (b *Backend) Observe(_ context.Context, s service.Spec) (port.Observation, error) {
	procs, err := b.Proc.Processes()
	if err != nil {
		return port.Observation{}, err
	}
	dirs := append([]string{service.TargetDir(b.Root, s)}, s.Monitor.Paths...)
	match := func(exe string) bool {
		if exe == "" {
			return false
		}
		if len(s.Exec.Argv) > 0 && exe == s.Exec.Argv[0] {
			return true
		}
		for _, d := range dirs {
			if exe == d || strings.HasPrefix(exe, strings.TrimSuffix(d, "/")+"/") {
				return true
			}
		}
		return false
	}
	for _, p := range procs {
		if !match(path.Clean(p.Exe)) {
			continue
		}
		o := port.Observation{Present: true, ActiveState: "active", SubState: "running", MainPID: p.PID,
			ExecStart: []string{p.Exe}}
		if b.UserName != nil {
			o.User = b.UserName(p.UID)
		}
		if b.GroupName != nil {
			o.Group = b.GroupName(p.GID)
		}
		return o, nil
	}
	return port.Observation{Present: false, ActiveState: "inactive", SubState: "dead"}, nil
}
