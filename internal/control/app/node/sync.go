package node

import (
	"fmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func (m *Module) syncCreate(c module.TypedCall[api.NodeSyncCreateParams]) (any, error) {
	p := c.Params
	conflict := dn.ConflictPolicy(p.Conflict)
	if conflict == "" {
		conflict = dn.ConflictReject
	}
	if conflict != dn.ConflictReject && conflict != dn.ConflictSourceWins {
		return nil, fault.User(fault.Invalid, "err.detail.node.conflict_reject_source_wins", nil, "conflict must be reject or source_wins")
	}
	if len(p.Targets) == 0 || len(p.Objects) == 0 {
		return nil, fault.User(fault.Invalid, "err.detail.node.targets_and_objects_required", nil, "targets and objects required")
	}
	objs := make([]dn.SyncObjectRef, 0, len(p.Objects))
	for _, o := range p.Objects {
		if !dn.ValidPortable(o.Kind) || o.Name == "" {
			return nil, fault.User(fault.Invalid, "err.detail.node.invalid_portable_object", map[string]string{"object": fmt.Sprint(o.Kind), "value": fmt.Sprint(o.Name)}, "invalid portable object %s/%s", o.Kind, o.Name)
		}
		objs = append(objs, dn.SyncObjectRef{Kind: o.Kind, Name: o.Name})
	}
	now := m.now()
	id := m.Env.IDs.New()
	job := dn.SyncJob{ID: id, SourceNodeID: p.SourceNodeID, Targets: append([]string(nil), p.Targets...), Objects: objs, Conflict: conflict, Phase: dn.PhasePending, CreatedBy: c.Caller.User, CreatedAt: now, UpdatedAt: now}
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		st, err := m.requireHub(r)
		if err != nil {
			return err
		}
		src := p.SourceNodeID
		if src == "" {
			src = st.NodeID
		}
		if src == "" {
			return fault.User(fault.Invalid, "err.detail.node.source_node_required", nil, "source node required")
		}
		job.SourceNodeID = src
		for _, nid := range append([]string{src}, p.Targets...) {
			n, ok, err := r.NodeGet(nid)
			if err != nil {
				return err
			}
			if !ok || n.Status == dn.StatusRevoked {
				return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": fmt.Sprint(nid)}, "node %s not found", nid)
			}
		}
		// Two-phase: mark preparing then prepared with payload digest of object list.
		job.Phase = dn.PhasePreparing
		job.UpdatedAt = m.now()
		if err := r.SyncPut(job); err != nil {
			return err
		}
		job.TargetResults = dn.InitTargetResults(job.Targets, m.now())
		job.Phase = dn.PhasePrepared
		job.UpdatedAt = m.now()
		// Stay at prepared until targets report real apply via session work.
		return r.SyncPut(job)
	})
	if err != nil {
		return nil, err
	}
	return api.NodeSyncCreateResult{Job: toSyncJob(job)}, nil
}

func (m *Module) syncShow(c module.TypedCall[api.NodeSyncShowParams]) (any, error) {
	p := c.Params
	var job api.NodeSyncJob
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		j, ok, err := r.SyncGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "sync job", "name": fmt.Sprint(p.ID)}, "sync job %s not found", p.ID)
		}
		job = toSyncJob(j)
		return nil
	})
	return job, err
}

func (m *Module) syncList(c module.TypedCall[api.Empty]) (any, error) {
	var out []api.NodeSyncJob
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		list, err := r.SyncList()
		if err != nil {
			return err
		}
		for _, j := range list {
			out = append(out, toSyncJob(j))
		}
		return nil
	})
	return api.NodeSyncListResult{Jobs: out}, err
}

func (m *Module) syncCancel(c module.TypedCall[api.NodeSyncCancelParams]) (any, error) {
	p := c.Params
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		j, ok, err := r.SyncGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "sync job", "name": fmt.Sprint(p.ID)}, "sync job %s not found", p.ID)
		}
		switch j.Phase {
		case dn.PhaseSucceeded, dn.PhaseFailed, dn.PhaseCancelled:
			return fault.User(fault.Conflict, "err.detail.node.job_already", map[string]string{"already": fmt.Sprint(j.Phase)}, "job already %s", j.Phase)
		}
		j.Phase = dn.PhaseCancelled
		j.UpdatedAt = m.now()
		return r.SyncPut(j)
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}
