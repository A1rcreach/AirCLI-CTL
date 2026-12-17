package observe

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// dockerCandidate is the wire form of a container's or compose project's
// discovery metadata (nil stays nil).
func dockerCandidate(d *spi.DockerCandidate) *api.DockerCandidate {
	if d == nil {
		return nil
	}
	out := &api.DockerCandidate{Project: d.Project, WorkingDir: d.WorkingDir, ConfigFiles: strs(d.ConfigFiles), Image: d.Image,
		Status: d.Status, ExitCode: d.ExitCode, Restart: d.Restart, AutoRemove: d.AutoRemove, Oneoff: d.Oneoff, Created: d.Created,
		Labels: d.Labels, Binds: strs(d.Binds)}
	if out.Labels == nil {
		out.Labels = map[string]string{}
	}
	for _, x := range d.Members {
		out.Members = append(out.Members, api.DockerMember{Name: x.Name, ID: x.ID, Component: x.Component, Status: x.Status, ExitCode: x.ExitCode, Restart: x.Restart})
	}
	return out
}

func strs(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Roots answers the service roots (app/layout).
type Roots interface {
	Roots(ctx context.Context) ([]layout.ServiceRoot, error)
}

func wireRoots(rs []layout.ServiceRoot) []api.ServiceRoot {
	out := make([]api.ServiceRoot, 0, len(rs))
	for _, r := range rs {
		out = append(out, api.ServiceRoot{Name: r.Name, Path: r.Path, Pattern: r.Pattern, Mode: string(r.Mode), MonitorDefault: r.MonitorDefault,
			Ignore: strs(r.Ignore), Builtin: r.Builtin})
	}
	return out
}
