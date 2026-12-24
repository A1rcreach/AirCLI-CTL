package service

import (
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// dockerContainer checks the record is a docker service with one container (not a
// compose project), installed when managed.
func dockerContainer(rec svc.Record) error {
	d := rec.Spec.Runtime.Docker
	switch {
	case d == nil:
		return fault.User(fault.Unsupported, "err.detail.service.is_not_a_docker_service", map[string]string{"service": fmt.Sprint(rec.Name())}, "service %s is not a docker service", rec.Name())
	case d.Project != "":
		return fault.User(fault.Unsupported, "err.detail.service.service_compose_project_back_up_restore", map[string]string{"service": fmt.Sprint(rec.Name())}, "service %s is a compose project: back up or restore its containers as services of their own", rec.Name())
	case rec.Origin == svc.OriginManaged && !rec.Installed:
		return fault.User(fault.Conflict, "err.detail.service.service_installed_container", map[string]string{"service": fmt.Sprint(rec.Name())}, "service %s is not installed: it has no container", rec.Name())
	}
	return nil
}

// backupContainer runs a manual ACBK backup for a docker service via its
// configured backup policy.
func (m *Module) backupContainer(c *module.Call, rec svc.Record, p *api.ServiceBackupParams) (any, error) {
	if err := dockerContainer(rec); err != nil {
		return nil, err
	}
	if len(p.Mounts) > api.BackupMaxMounts {
		return nil, fault.User(fault.Invalid, "err.detail.docker.at_most_mounts", map[string]string{"most": fmt.Sprint(api.BackupMaxMounts)}, "at most %d mounts", api.BackupMaxMounts)
	}
	if p.PolicyID == "" {
		return nil, fault.User(fault.Invalid, "err.detail.service.policy_id_required", nil, "policy_id is required")
	}
	if m.Backups == nil {
		return nil, fault.User(fault.Internal, "err.detail.internal", nil, "backup runner is not configured")
	}
	res, err := m.Backups.RunServiceBackup(c.Ctx, port.ServiceBackupRequest{
		ServiceName: rec.Name(),
		PolicyID:    p.PolicyID,
		Mounts:      p.Mounts,
	})
	if err != nil {
		return nil, err
	}
	if m.Events != nil {
		m.Events.Publish(c.Ctx, api.EventServiceBackedUp, rec.Name(), res.SnapshotID)
	}
	return api.OpResult{
		Text: api.Result("result.service.archive", "path", res.ObjectKey),
		Detail: map[string]string{
			"run_id":      res.RunID,
			"snapshot_id": res.SnapshotID,
			"object_key":  res.ObjectKey,
		},
	}, nil
}

// restore restores an ACBK snapshot into a docker service's container.
// Without remaps (local restore) the existing container is stopped while
// mounts are written and started again when it ran. With remaps (cross-node)
// the managed container is rebuilt from the remapped Spec, snapshot data is
// written into the new mounts, and the service is left stopped for an explicit
// service.start.
func (m *Module) restore(c module.TypedCall[api.ServiceRestoreParams]) (any, error) {
	p := c.Params
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := stale(c.Call, rec); err != nil {
		return nil, err
	}
	if err := m.requireRecordHostCapabilityReady(c.Ctx, rec); err != nil {
		return nil, err
	}
	if p.SnapshotID == "" {
		return nil, fault.User(fault.Invalid, "err.detail.service.snapshot_id_required", nil, "snapshot_id is required")
	}
	if len(p.Mounts) > api.BackupMaxMounts {
		return nil, fault.User(fault.Invalid, "err.detail.docker.at_most_mounts", map[string]string{"most": fmt.Sprint(api.BackupMaxMounts)}, "at most %d mounts", api.BackupMaxMounts)
	}
	if m.Backups == nil {
		return nil, fault.User(fault.Internal, "err.detail.internal", nil, "backup runner is not configured")
	}
	if len(p.Remaps) > 0 {
		return m.restoreRemapped(c.Call, rec, p, p.Remaps)
	}
	return m.restoreLocal(c.Call, rec, p)
}

func (m *Module) restoreLocal(c *module.Call, rec svc.Record, p *api.ServiceRestoreParams) (any, error) {
	if err := dockerContainer(rec); err != nil {
		return nil, err
	}
	if err := lifecycleError(rec); err != nil {
		return nil, err
	}
	res, err := m.Backups.RunServiceRestore(c.Ctx, port.ServiceRestoreRequest{
		ServiceName: p.Name,
		SnapshotID:  p.SnapshotID,
		Mounts:      p.Mounts,
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{
		Text:   api.Result("result.service.restored", "archive", res.SnapshotID, "name", p.Name),
		Detail: map[string]string{"snapshot_id": res.SnapshotID},
	}, nil
}

func (m *Module) restoreRemapped(c *module.Call, rec svc.Record, p *api.ServiceRestoreParams, remaps []api.NodeRestoreRemap) (any, error) {
	if !managedContainer(rec) {
		return nil, fault.User(fault.Conflict, "err.detail.service.remapped_restore_rebuilds_the_container", map[string]string{"service": fmt.Sprint(p.Name)}, "remapped restore rebuilds the container from Spec; service %s must be a managed docker service (create and install it on the target first)", p.Name)
	}
	if !rec.Installed {
		return nil, fault.User(fault.Conflict, "err.detail.service.remapped_restore_requires_service_instal", map[string]string{"service": fmt.Sprint(p.Name)}, "remapped restore requires service %s installed on the target (service.install), then confirm restore so the remapped Spec can replace the container", p.Name)
	}
	if err := lifecycleError(rec); err != nil {
		return nil, err
	}
	next, err := m.applyRemapsToRecord(c, rec, remaps)
	if err != nil {
		return nil, err
	}
	next.Installed = true
	next.Spec.Desired.State = svc.RunStopped
	next.Spec.Runtime.Docker = cloneDocker(next.Spec.Runtime.Docker)
	h, err := m.layout(c.Ctx)
	if err != nil {
		return nil, err
	}
	dir, err := h.Roots.Dir(next.Spec)
	if err != nil {
		return nil, err
	}
	create := dockerCreate(dir, next.Spec)
	createJSON, err := json.Marshal(create)
	if err != nil {
		return nil, err
	}
	res, err := m.Backups.RunServiceRestore(c.Ctx, port.ServiceRestoreRequest{
		ServiceName: p.Name,
		SnapshotID:  p.SnapshotID,
		Mounts:      p.Mounts,
		CreateJSON:  createJSON,
	})
	if err != nil {
		return nil, err
	}
	if res.NewContainerID != "" && next.Spec.Runtime.Docker != nil {
		next.Spec.Runtime.Docker.ID = res.NewContainerID
	}
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		return r.PutService(next, rec.Revision)
	}); err != nil {
		return nil, err
	}
	return api.OpResult{
		Text:   api.Result("result.service.restored_remap", "archive", res.SnapshotID, "name", p.Name),
		Detail: map[string]string{"snapshot_id": res.SnapshotID},
	}, nil
}

func (m *Module) templateList(module.TypedCall[api.Empty]) (any, error) {
	out := api.ServiceTemplateListResult{Templates: []api.ServiceTemplate{}}
	for _, t := range svc.Templates() {
		out.Templates = append(out.Templates, api.ServiceTemplate{ID: t.ID, Description: t.Description, Spec: SpecToAPI(t.Spec)})
	}
	return out, nil
}
