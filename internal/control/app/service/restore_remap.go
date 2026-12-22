package service

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/jsonstrict"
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

func domainRemapsToAPI(in []dn.RestoreRemap) []api.NodeRestoreRemap {
	out := make([]api.NodeRestoreRemap, 0, len(in))
	for _, r := range in {
		out = append(out, api.NodeRestoreRemap{
			RunAsUser: r.RunAsUser, RunAsGroup: r.RunAsGroup,
			PathFrom: r.PathFrom, PathTo: r.PathTo,
			PortFrom: r.PortFrom, PortTo: r.PortTo,
		})
	}
	return out
}

// remapsSidecarInfo is the cross-node sidecar next to a staged archive.
type remapsSidecarInfo struct {
	JobID         string
	ContentSHA256 string
	Remaps        []api.NodeRestoreRemap
}

func (m *Module) loadRemapsSidecar(ctx context.Context, service, archive string) (remapsSidecarInfo, error) {
	var empty remapsSidecarInfo
	if m.Machine == nil {
		return empty, nil
	}
	name := archive + ".remaps.json"
	raw, size, err := m.Machine.BackupReadRange(ctx, service, name, 0, api.ArchiveChunkBytes)
	if err != nil {
		// No sidecar is fine — local restore without cross-node remaps.
		return empty, nil
	}
	if size == 0 || len(raw) == 0 {
		return empty, nil
	}
	if int64(len(raw)) < size {
		return empty, fault.User(fault.Internal, "err.detail.service.remaps_sidecar_larger_than_one_chunk", nil, "remaps sidecar larger than one chunk")
	}
	var side dn.RemapsSidecar
	if err := jsonstrict.Decode(raw, &side); err != nil {
		return empty, fault.User(fault.Invalid, "err.detail.service.remaps_sidecar", nil, "remaps sidecar: %v", err)
	}
	return remapsSidecarInfo{
		JobID: side.JobID, ContentSHA256: side.ContentSHA256,
		Remaps: domainRemapsToAPI(side.Remaps),
	}, nil
}

func (m *Module) reportRestoreConfirm(ctx context.Context, side remapsSidecarInfo, service, archive string, restoreErr error) {
	if side.JobID == "" || m.RestoreConfirm == nil {
		return
	}
	ok := restoreErr == nil
	errMsg := ""
	if restoreErr != nil {
		errMsg = restoreErr.Error()
	}
	_ = m.RestoreConfirm.ReportRestoreConfirm(ctx, side.JobID, service, archive, side.ContentSHA256, ok, errMsg)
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
