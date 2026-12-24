package node

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

const restoreRelayTimeout = 30 * time.Minute

func (m *Module) restoreCreate(c module.TypedCall[api.NodeRestoreCreateParams]) (any, error) {
	p := c.Params
	if p.SourceNodeID == "" || p.TargetNodeID == "" || p.ServiceName == "" || p.Archive == "" || p.ContentSHA256 == "" {
		return nil, fault.User(fault.Invalid, "err.detail.node.source_target_service_name_archive_content", nil, "source, target, service_name, archive and content_sha256 required")
	}
	if p.SourceNodeID == p.TargetNodeID {
		return nil, fault.User(fault.Invalid, "err.detail.node.source_and_target_must_differ", nil, "source and target must differ")
	}
	remaps := make([]dn.RestoreRemap, 0, len(p.Remaps))
	for _, r := range p.Remaps {
		remaps = append(remaps, dn.RestoreRemap{RunAsUser: r.RunAsUser, RunAsGroup: r.RunAsGroup, PathFrom: r.PathFrom, PathTo: r.PathTo, PortFrom: r.PortFrom, PortTo: r.PortTo})
	}
	if err := dn.RequireRestoreRemaps(remaps); err != nil {
		return nil, err
	}
	now := m.now()
	id := m.Env.IDs.New()
	job := dn.RestoreJob{ID: id, SourceNodeID: p.SourceNodeID, TargetNodeID: p.TargetNodeID, ServiceName: p.ServiceName, Archive: p.Archive, ContentSHA256: p.ContentSHA256, Remaps: remaps, Phase: dn.PhasePending, CreatedBy: c.Caller.User, CreatedAt: now, UpdatedAt: now}
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		if _, err := m.requireHub(r); err != nil {
			return err
		}
		for _, nid := range []string{p.SourceNodeID, p.TargetNodeID} {
			n, ok, err := r.NodeGet(nid)
			if err != nil {
				return err
			}
			if !ok || n.Status == dn.StatusRevoked {
				return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": fmt.Sprint(nid)}, "node %s not found", nid)
			}
		}
		job.Phase = dn.PhasePreparing
		job.UpdatedAt = m.now()
		if err := r.RestorePut(job); err != nil {
			return err
		}
		// Prepare validates hash format; commit marks orchestration ready.
		if _, err := hex.DecodeString(p.ContentSHA256); err != nil || len(p.ContentSHA256) != 64 {
			job.Phase = dn.PhaseFailed
			job.Error = "content_sha256 must be sha256 hex"
			job.UpdatedAt = m.now()
			_ = r.RestorePut(job)
			return fault.User(fault.Invalid, "err.detail.node.content_sha256_hex", nil, "content_sha256 must be sha256 hex")
		}
		if err := dn.RequireRestoreRemaps(remaps); err != nil {
			job.Phase = dn.PhaseFailed
			job.Error = err.Error()
			job.UpdatedAt = m.now()
			_ = r.RestorePut(job)
			return err
		}
		job.TargetResults = dn.InitTargetResults([]string{job.TargetNodeID}, m.now())
		job.Phase = dn.PhasePrepared
		job.UpdatedAt = m.now()
		// Stay prepared until target reports real stage/apply via session.
		return r.RestorePut(job)
	})
	if err != nil {
		return nil, err
	}
	// Snapshot the wire result before any background relay: RelayRestore
	// mutates TargetResults of the stored job, and an in-memory store may
	// share that slice with this local value.
	out := api.NodeRestoreCreateResult{Job: toRestoreJob(job)}
	// If both source and target tunnels are currently connected, start streaming
	// the archive immediately over StreamBlob (0x05) in the background.
	if _, okSrc := m.Registry().Get(job.SourceNodeID); okSrc {
		if _, okDst := m.Registry().Get(job.TargetNodeID); okDst {
			id := job.ID
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), restoreRelayTimeout)
				defer cancel()
				_ = m.RelayRestore(ctx, id)
			}()
		}
	}
	return out, nil
}

func (m *Module) restoreShow(c module.TypedCall[api.NodeRestoreShowParams]) (any, error) {
	p := c.Params
	var job api.NodeRestoreJob
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		j, ok, err := r.RestoreGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "restore job", "name": fmt.Sprint(p.ID)}, "restore job %s not found", p.ID)
		}
		job = toRestoreJob(j)
		return nil
	})
	return job, err
}

func (m *Module) restoreList(c module.TypedCall[api.Empty]) (any, error) {
	var out []api.NodeRestoreJob
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		list, err := r.RestoreList()
		if err != nil {
			return err
		}
		for _, j := range list {
			out = append(out, toRestoreJob(j))
		}
		return nil
	})
	return api.NodeRestoreListResult{Jobs: out}, err
}

func (m *Module) restoreCancel(c module.TypedCall[api.NodeRestoreCancelParams]) (any, error) {
	p := c.Params
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		j, ok, err := r.RestoreGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "restore job", "name": fmt.Sprint(p.ID)}, "restore job %s not found", p.ID)
		}
		switch j.Phase {
		case dn.PhaseSucceeded, dn.PhaseFailed, dn.PhaseCancelled:
			return fault.User(fault.Conflict, "err.detail.node.job_already", map[string]string{"already": fmt.Sprint(j.Phase)}, "job already %s", j.Phase)
		}
		j.Phase = dn.PhaseCancelled
		j.UpdatedAt = m.now()
		return r.RestorePut(j)
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}
