// Package nohup is the observe-only backend for processes started outside
// any service manager (nohup, screen, a shell loop). It finds them in
// /proc by executable path; every write capability is unsupported.
package nohup

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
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

func (b *Backend) Kind() string { return "nohup" }

func unsupported(what string) error {
	return fmt.Errorf("nohup services are observe-only: %s: %w", what, fault.Unsupported)
}

func (b *Backend) Current(context.Context, string) ([]byte, error) {
	return nil, unsupported("read artifact")
}
func (b *Backend) Logs(context.Context, string, int) ([]string, error) {
	return nil, unsupported("logs")
}

// Observe finds the service's process: an executable inside the service
// directory or one of its monitored paths, or exactly its program.
func (b *Backend) Observe(_ context.Context, s machine.Service) (port.Observation, error) {
	procs, err := b.Proc.Processes()
	if err != nil {
		return port.Observation{}, err
	}
	dirs := append([]string{s.Dir(b.Root)}, s.Monitor.Paths...)
	match := func(exe string) bool {
		if exe == "" {
			return false
		}
		if s.Program != "" && exe == s.Program {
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
