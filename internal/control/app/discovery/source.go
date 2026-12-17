package discovery

import (
	"context"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dd "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/discovery"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
)

// Source is one automatic registration source (stage 1): it declares
// itself (name, runtime, cadence, policy: its stable window and ignore
// rules, from its settings) and lists its candidates. A source knows
// no service record and no service root.
type Source interface {
	Describe(ctx context.Context) (dd.Source, error)
	List(ctx context.Context) (dd.Listing, error)
}

// dockerSource is the Docker source: compose projects and containers
// as the host agent's docker runtime lists them (state.candidates),
// steered by discovery.docker.*.
type dockerSource struct {
	machine Machine
	values  SettingReader
}

// Describe reads the source's settings.
func (s *dockerSource) Describe(ctx context.Context) (dd.Source, error) {
	d := dd.Source{Name: "docker", Runtime: string(svc.RuntimeDocker), Policy: dd.Defaults()}
	var err error
	if d.Cadence, err = s.values.Int(ctx, Cadence); err != nil {
		return d, err
	}
	mode, err := s.values.Enum(ctx, Mode)
	if err != nil {
		return d, err
	}
	d.Policy.Mode = dd.Mode(mode)
	if d.Policy.StableSeconds, err = s.values.Int(ctx, StableSeconds); err != nil {
		return d, err
	}
	if d.Policy.ExcludeNames, err = s.values.List(ctx, ExcludeNames); err != nil {
		return d, err
	}
	if d.Policy.IncludeStopped, err = s.values.Bool(ctx, IncludeStopped); err != nil {
		return d, err
	}
	d.Policy.GCGraceMinutes, err = s.values.Int(ctx, GCGraceMinutes)
	return d, err
}

// List lists the docker candidates.
func (s *dockerSource) List(ctx context.Context) (dd.Listing, error) {
	c, err := s.machine.Candidates(ctx)
	if err != nil {
		return dd.Listing{}, err
	}
	l := dd.Listing{Objects: []dd.Object{},
		Listed: slices.ContainsFunc(c.Runtimes, func(r api.CandidateRuntime) bool { return r.Kind == string(svc.RuntimeDocker) && r.Listed })}
	for _, x := range c.Candidates {
		d := x.Docker
		if x.Ref.Docker == nil || d == nil {
			continue
		}
		o := dd.Object{Image: d.Image, Status: d.Status, ExitCode: d.ExitCode, Restart: d.Restart, AutoRemove: d.AutoRemove,
			Oneoff: d.Oneoff, Created: d.Created, Labels: d.Labels, WorkingDir: d.WorkingDir, ConfigFiles: d.ConfigFiles, Binds: d.Binds}
		switch x.Source {
		case "compose":
			o.Kind, o.Name = dd.KindProject, x.Ref.Docker.Project
			for _, mb := range d.Members {
				o.Members = append(o.Members, dd.Member{Name: mb.Name, ID: mb.ID, Status: mb.Status, ExitCode: mb.ExitCode, Restart: mb.Restart})
			}
		case "container":
			o.Kind, o.Name, o.ID, o.Project = dd.KindContainer, x.Ref.Docker.Name, x.Ref.Docker.ID, d.Project
		default:
			continue
		}
		l.Objects = append(l.Objects, o)
	}
	return l, nil
}
