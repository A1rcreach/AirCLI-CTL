package service

import (
	"fmt"
	"path"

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

// backupContainer archives a docker service's container: its
// configuration and the data of the mounts named (none: every bind and
// volume mount), one reversible plan step (backup) the host agent writes
// into its archive directory. The container is read, never changed, so a
// registered one may be archived too.
func (m *Module) backupContainer(c *module.Call, rec svc.Record, mounts []string) (any, error) {
	if err := dockerContainer(rec); err != nil {
		return nil, err
	}
	if len(mounts) > api.BackupMaxMounts {
		return nil, fault.User(fault.Invalid, "err.detail.docker.at_most_mounts", map[string]string{"most": fmt.Sprint(api.BackupMaxMounts)}, "at most %d mounts", api.BackupMaxMounts)
	}
	h, err := m.Machine.Host(c.Ctx)
	if err != nil {
		return nil, err
	}
	name := rec.Name()
	file := fmt.Sprintf("%s-%s.tar.gz", name, m.Env.Clock.Now().UTC().Format("20060102T150405"))
	final := path.Join(h.ServiceBackups, name, file)
	b, err := extStep(name, api.ExtDockerBackup, rec.Spec.Identity(), api.ExtBackupParams{Name: name, Archive: file, Mounts: mounts})
	if err != nil {
		return nil, err
	}
	st, err := m.keep(c, rec, event{api.EventServiceBackedUp, name, final}, b)
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: st.OpID, Text: api.Result("result.service.archive", "path", final), Detail: map[string]string{"path": final, "archive": file}}, nil
}

// restore puts an archive's mount data back into a docker service's
// container. Without remaps (local restore) the existing container is
// stopped while mounts are written and started again when it ran. With
// remaps (cross-node) the managed container is rebuilt from the remapped
// Spec, archive data is written into the new mounts, and the service is
// left stopped for an explicit service.start. Final and alone in its plan
// (service.restore).
func (m *Module) restore(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceRestoreParams)
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := stale(c, rec); err != nil {
		return nil, err
	}
	if p.Archive == "" || path.Base(p.Archive) != p.Archive {
		return nil, fault.User(fault.Invalid, "err.detail.service.archive_file_name_service_ext_docker", map[string]string{"name": fmt.Sprint(p.Archive)}, "%q is not an archive file name (service ext docker backup list)", p.Archive)
	}
	if len(p.Mounts) > api.BackupMaxMounts {
		return nil, fault.User(fault.Invalid, "err.detail.docker.at_most_mounts", map[string]string{"most": fmt.Sprint(api.BackupMaxMounts)}, "at most %d mounts", api.BackupMaxMounts)
	}
	// Always load the cross-node sidecar for job_id binding; remaps in params win for apply.
	side, err := m.loadRemapsSidecar(c.Ctx, p.Name, p.Archive)
	if err != nil {
		return nil, err
	}
	remaps := p.Remaps
	if len(remaps) == 0 {
		remaps = side.Remaps
	}
	if len(remaps) > 0 {
		res, rerr := m.restoreRemapped(c, rec, p, remaps)
		m.reportRestoreConfirm(port.Detached(c.Ctx), side, p.Name, p.Archive, rerr)
		return res, rerr
	}
	// Local restore (no remaps) is not a cross-node confirm.
	return m.restoreLocal(c, rec, p)
}

// restoreLocal is the in-place mount restore (no remaps): same container,
// started again when it ran.
func (m *Module) restoreLocal(c *module.Call, rec svc.Record, p *api.ServiceRestoreParams) (any, error) {
	if err := dockerContainer(rec); err != nil {
		return nil, err
	}
	if err := lifecycleError(rec); err != nil {
		return nil, err
	}
	before, err := m.observe(c.Ctx, p.Name, false)
	if err != nil {
		return nil, err
	}
	if sup := before.Capabilities.Ext[api.ExtDockerRestore]; !sup.OK {
		return nil, refuseAPI(sup.Reason, "restore of service %s: %s", p.Name, sup.Reason.Key)
	}
	act, err := extStep(p.Name, api.ExtDockerRestore, rec.Spec.Identity(), api.ExtBackupParams{Name: p.Name, Archive: p.Archive, Mounts: p.Mounts})
	if err != nil {
		return nil, err
	}
	st, err := m.commit(c, change{}, event{api.EventServiceExtApplied, p.Name, api.ExtDockerRestore}, p.Name, rec.Revision, act)
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.service.restored", "archive", p.Archive, "name", p.Name)), nil
}

// restoreRemapped rebuilds an installed managed docker container from the
// remapped Spec, writes archive data into the new mounts, and leaves the
// service stopped. The service record must already exist on the target;
// remapped restore does not invent a Spec from an archive alone.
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
	// keep Docker.ID so register and restore Expect still name the container being replaced; Bind updates it after create
	h, err := m.layout(c.Ctx)
	if err != nil {
		return nil, err
	}
	dir, err := h.Roots.Dir(next.Spec)
	if err != nil {
		return nil, err
	}
	create := dockerCreate(dir, next.Spec)
	before, err := m.observe(c.Ctx, p.Name, false)
	if err != nil {
		return nil, err
	}
	if sup := before.Capabilities.Ext[api.ExtDockerRestore]; !sup.OK {
		return nil, refuseAPI(sup.Reason, "restore of service %s: %s", p.Name, sup.Reason.Key)
	}
	act, err := extStep(p.Name, api.ExtDockerRestore, rec.Spec.Identity(), api.ExtBackupParams{
		Name: p.Name, Archive: p.Archive, Mounts: p.Mounts,
		Create: &create,
	})
	if err != nil {
		return nil, err
	}
	st, err := m.put(c, next, rec.Revision, event{api.EventServiceExtApplied, p.Name, api.ExtDockerRestore}, nil, []api.Step{act})
	if err != nil {
		return nil, err
	}
	return result(st, api.Result("result.service.restored_remap", "archive", p.Archive, "name", p.Name)), nil
}

func (m *Module) templateList(*module.Call) (any, error) {
	out := api.ServiceTemplateListResult{Templates: []api.ServiceTemplate{}}
	for _, t := range svc.Templates() {
		out.Templates = append(out.Templates, api.ServiceTemplate{ID: t.ID, Description: t.Description, Spec: SpecToAPI(t.Spec)})
	}
	return out, nil
}
