package service

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
)

func apiRemapsToDomain(in []api.NodeRestoreRemap) []svc.RestoreRemap {
	out := make([]svc.RestoreRemap, 0, len(in))
	for _, r := range in {
		out = append(out, svc.RestoreRemap{
			RunAsUser: r.RunAsUser, RunAsGroup: r.RunAsGroup,
			PathFrom: r.PathFrom, PathTo: r.PathTo,
			PortFrom: r.PortFrom, PortTo: r.PortTo,
		})
	}
	return out
}

func (m *Module) applyRemapsToRecord(c *module.Call, rec svc.Record, remaps []api.NodeRestoreRemap) (svc.Record, error) {
	if len(remaps) == 0 {
		return rec, nil
	}
	next := rec
	spec := next.Spec
	if err := svc.ApplyRestoreRemaps(&spec, apiRemapsToDomain(remaps)); err != nil {
		return rec, err
	}
	others, err := m.List(c.Ctx)
	if err != nil {
		return rec, err
	}
	specs := make([]svc.Spec, 0, len(others))
	for _, o := range others {
		specs = append(specs, o.Spec)
	}
	for _, r := range remaps {
		if r.PortTo != 0 {
			if err := svc.RemapPortConflict(specs, rec.Name(), r.PortTo); err != nil {
				return rec, err
			}
		}
		if r.PathTo != "" {
			if err := svc.RemapPathConflict(specs, rec.Name(), r.PathTo); err != nil {
				return rec, err
			}
		}
	}
	next.Spec = spec
	return next, nil
}
