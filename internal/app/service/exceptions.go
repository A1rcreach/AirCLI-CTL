package service

import (
	"errors"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// dbOnly runs a DB-only write as a journaled operation.
func (m *Module) dbOnly(c *kit.Call, op api.Op, subject string, plan any, check func(port.Tx) error, commit func(port.Tx) error) (string, error) {
	o, err := m.Journal.Begin(c.Ctx, string(op), subject, c.Subject.UID, plan, check)
	if err != nil {
		return "", err
	}
	c.OpID = o.ID()
	if err := o.Commit(c.Ctx, commit); err != nil {
		return "", o.Abort(c.Ctx, err)
	}
	return o.ID(), nil
}

func (m *Module) approveRunAs(c *kit.Call) (any, error) {
	p := c.Params.(*api.ApproveRunAsParams)
	if err := validate.Text(p.Reason, "reason", 300); err != nil || strings.TrimSpace(p.Reason) == "" {
		return nil, kit.Invalid("a reason is required")
	}
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged {
		return nil, kit.Conflict("run-as exceptions apply to managed services only")
	}
	if rec.State == svc.StateInstalled {
		return nil, kit.Conflict("service %s is installed; uninstall, approve, then install", p.Name)
	}
	if err := m.checkRunAs(p.User, p.Group); err != nil {
		return nil, err
	}
	spec := rec.Spec
	spec.User, spec.Group = p.User, p.Group
	now := m.Env.Now().Unix()
	id, err := m.dbOnly(c, api.OpServiceApproveRunAs, p.Name, p, unchanged(rec), func(tx port.Tx) error {
		rec.Spec = spec
		rec.UpdatedAt = now
		if err := tx.PutService(rec, rec.Revision); err != nil {
			return err
		}
		// A sandbox approval was bound to the old spec; it is now stale.
		return tx.PutApproval(svc.Approval{Service: p.Name, Kind: svc.ApprovalRunAs, SpecDigest: svc.Digest(spec),
			User: p.User, Group: p.Group, Reason: p.Reason, ApprovedByUID: c.Subject.UID, ApprovedBy: c.Subject.User, CreatedAt: now})
	})
	if err != nil {
		return nil, err
	}
	m.publish(c.Ctx, "service.run_as_approved", p.Name, p.User+":"+p.Group)
	return api.OpResult{OpID: id, Message: "run-as " + p.User + ":" + p.Group + " approved for " + p.Name + " (bound to the current spec)"}, nil
}

func (m *Module) approveSandbox(c *kit.Call) (any, error) {
	p := c.Params.(*api.ApproveSandboxParams)
	if err := validate.Text(p.Reason, "reason", 300); err != nil || strings.TrimSpace(p.Reason) == "" {
		return nil, kit.Invalid("a reason is required")
	}
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged {
		return nil, kit.Conflict("sandbox exceptions apply to managed services only")
	}
	if rec.State == svc.StateInstalled {
		return nil, kit.Conflict("service %s is installed; uninstall, approve, then install", p.Name)
	}
	now := m.Env.Now().Unix()
	id, err := m.dbOnly(c, api.OpServiceApproveSandbox, p.Name, p, unchanged(rec), func(tx port.Tx) error {
		return tx.PutApproval(svc.Approval{Service: p.Name, Kind: svc.ApprovalSandbox, SpecDigest: svc.Digest(rec.Spec),
			Reason: p.Reason, ApprovedByUID: c.Subject.UID, ApprovedBy: c.Subject.User, CreatedAt: now})
	})
	if err != nil {
		return nil, err
	}
	m.publish(c.Ctx, "service.sandbox_approved", p.Name, "")
	return api.OpResult{OpID: id, Message: "NoNewPrivileges=no approved for " + p.Name + " (bound to the current spec)"}, nil
}

func (m *Module) revoke(kind string) kit.Handler {
	op := api.OpServiceRevokeRunAs
	if kind == svc.ApprovalSandbox {
		op = api.OpServiceRevokeSandbox
	}
	return func(c *kit.Call) (any, error) {
		name := c.Params.(*api.NameParams).Name
		rec, apps, err := m.load(c.Ctx, name)
		if err != nil {
			return nil, err
		}
		if _, ok := apps[kind]; !ok {
			return nil, kit.NotFound("service %s has no %s approval", name, kind)
		}
		if rec.State == svc.StateInstalled {
			return nil, kit.Conflict("service %s is installed; uninstall it before revoking", name)
		}
		id, err := m.dbOnly(c, op, name, map[string]string{"kind": kind}, unchanged(rec), func(tx port.Tx) error {
			if kind == svc.ApprovalRunAs {
				rec.Spec.User, rec.Spec.Group = m.Env.OpsUser, m.Env.OpsGroup
				rec.UpdatedAt = m.Env.Now().Unix()
				if err := tx.PutService(rec, rec.Revision); err != nil {
					return err
				}
			}
			return tx.DeleteApproval(name, kind)
		})
		if err != nil {
			return nil, err
		}
		m.publish(c.Ctx, "service."+kind+"_revoked", name, "")
		return api.OpResult{OpID: id, Message: kind + " approval revoked for " + name}, nil
	}
}

func (m *Module) register(c *kit.Call) (any, error) {
	p := c.Params.(*api.ServiceRegisterParams)
	if err := validate.ServiceName(p.Name); err != nil {
		return nil, err
	}
	if !svc.Kinds[p.Kind] {
		return nil, kit.Invalid("invalid kind %q", p.Kind)
	}
	if err := validate.AbsPath(p.Target); err != nil {
		return nil, err
	}
	if p.Unit != "" {
		if err := validate.UnitName(p.Unit); err != nil {
			return nil, err
		}
	}
	desired := svc.Desired{Ports: p.Ports, DependsOn: []string{}, Policy: svc.PolicyReport}
	if desired.Ports == nil {
		desired.Ports = []int{}
	}
	if p.Unit != "" {
		desired.State = svc.RunRunning
	}
	if err := desired.Validate(p.Name, svc.OriginRegistered); err != nil {
		return nil, err
	}
	for _, x := range p.Paths {
		if err := validate.AbsPath(x); err != nil {
			return nil, err
		}
	}
	for _, x := range p.Containers {
		if err := validate.Label(x, "container"); err != nil {
			return nil, err
		}
	}
	if p.Note != "" {
		if err := validate.Text(p.Note, "note", 300); err != nil {
			return nil, err
		}
	}
	now := m.Env.Now().Unix()
	rec := svc.Record{Name: p.Name, Kind: p.Kind, Origin: svc.OriginRegistered, Unit: p.Unit, State: svc.StatePrepared,
		Spec: svc.Spec{Name: p.Name, Kind: p.Kind, Target: p.Target, Desired: desired, Paths: p.Paths, Containers: p.Containers},
		Note: p.Note, CreatedAt: now, UpdatedAt: now}
	id, err := m.dbOnly(c, api.OpServiceRegister, p.Name, p, nil, func(tx port.Tx) error {
		if err := m.unitUnclaimed(tx, p.Unit, p.Name); err != nil {
			return err
		}
		return tx.PutService(rec, 0)
	})
	if errors.Is(err, port.ErrConflict) {
		return nil, kit.Conflict("service %s already exists", p.Name)
	}
	if err != nil {
		return nil, err
	}
	m.publish(c.Ctx, "service.registered", p.Name, p.Target)
	return api.OpResult{OpID: id, Message: "service " + p.Name + " registered"}, nil
}

// unitUnclaimed refuses a unit already bound to another service record.
func (m *Module) unitUnclaimed(tx port.Tx, unit, self string) error {
	if unit == "" {
		return nil
	}
	all, err := tx.ListServices()
	if err != nil {
		return err
	}
	for _, r := range all {
		if r.Unit == unit && r.Name != self {
			return kit.Conflict("unit %s already belongs to service %s", unit, r.Name)
		}
	}
	return nil
}

// adopt backs up an external unit's original text so that the next install
// replaces it with the hardened rendering and restore can bring it back.
func (m *Module) adopt(c *kit.Call) (any, error) {
	p := c.Params.(*api.ServiceAdoptParams)
	if err := validate.UnitName(p.Unit); err != nil {
		return nil, err
	}
	if !strings.HasSuffix(p.Unit, ".service") || strings.HasPrefix(p.Unit, "airctl") {
		return nil, kit.Invalid("only non-airctl .service units can be adopted")
	}
	rec, apps, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged || rec.State == svc.StateInstalled {
		return nil, kit.Conflict("adopt needs a created, not yet installed managed service %s (service create first)", p.Name)
	}
	if rec.Kind != p.Kind {
		return nil, kit.Conflict("service %s has kind %s", p.Name, rec.Kind)
	}
	_ = apps
	st, err := m.Units.Status(c.Ctx, p.Unit)
	if err != nil {
		return nil, err
	}
	frag := st.FragmentPath
	if !allowedFragment(frag, m.UnitFiles.Dir()) || path.Base(frag) != p.Unit {
		return nil, kit.Unsafe("unit %s comes from %q, which airctl does not adopt", p.Unit, frag)
	}
	text, _, err := m.Files.ReadFile(frag, 1<<20)
	if err != nil {
		return nil, err
	}
	sum := svc.TextDigest(text)
	backup := path.Join(m.Env.Layout.UnitBackups(), p.Name+"-"+sum[:16]+".service")
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceAdopt), p.Name, c.Subject.UID, p, func(tx port.Tx) error {
		if err := unchanged(rec)(tx); err != nil {
			return err
		}
		return m.unitUnclaimed(tx, p.Unit, p.Name)
	})
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	if err := op.Undo(c.Ctx, journal.Step{Kind: journal.RemoveFile, Path: backup}); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.Files.EnsureDir(m.Env.Layout.UnitBackups(), layout.StateMode, 0, 0); err != nil {
		return fail(err)
	}
	_ = m.Files.Remove(backup)
	if err := m.Files.CreateExcl(backup, text, layout.PrivateFileMode, 0, 0); err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	now := m.Env.Now().Unix()
	err = op.Commit(c.Ctx, func(tx port.Tx) error {
		rec.Origin = svc.OriginAdopted
		rec.Unit = p.Unit
		rec.UpdatedAt = now
		if rec.Spec.Desired.Policy == svc.PolicyAuto {
			rec.Spec.Desired.Policy = svc.PolicyApply // auto is for units airctl renders from scratch
		}
		if err := tx.PutService(rec, rec.Revision); err != nil {
			return err
		}
		return tx.PutUnitBackup(svc.UnitBackup{Service: p.Name, Unit: p.Unit, SHA256: sum, Path: frag, CreatedAt: now})
	})
	if err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "service.adopted", p.Name, p.Unit)
	return api.OpResult{OpID: op.ID(), Message: "unit " + p.Unit + " adopted by " + p.Name + "; original backed up (sha256 " + sum[:16] + "…). Run service install to apply the managed unit."}, nil
}

func allowedFragment(frag, unitDir string) bool {
	for _, d := range []string{unitDir, "/lib/systemd/system", "/usr/lib/systemd/system"} {
		if path.Dir(frag) == d {
			return true
		}
	}
	return false
}

// restore puts back the original unit recorded at adoption; only the backup
// registered in the database is used and its sha256 must match (C2).
func (m *Module) restore(c *kit.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginAdopted {
		return nil, kit.Conflict("service %s is not adopted", name)
	}
	var ub svc.UnitBackup
	if err := m.Store.Read(c.Ctx, func(tx port.Tx) error { var err error; ub, err = tx.GetUnitBackup(name); return err }); err != nil {
		return nil, err
	}
	sum := ub.SHA256
	backup := path.Join(m.Env.Layout.UnitBackups(), name+"-"+sum[:16]+".service")
	text, _, err := m.Files.ReadFile(backup, 1<<20)
	if err != nil {
		return nil, kit.Unsafe("registered backup of %s is unreadable: %v", ub.Unit, err)
	}
	if svc.TextDigest(text) != sum {
		return nil, kit.Unsafe("backup of %s does not match the sha256 recorded at adoption; refusing to restore", ub.Unit)
	}
	unit := ub.Unit
	etcPath := path.Join(m.UnitFiles.Dir(), unit)
	before, err := m.Units.Status(c.Ctx, unit)
	if err != nil && !errors.Is(err, port.ErrNotFound) {
		return nil, err
	}
	wasActive := before.ActiveState == "active"
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceRestore), name, c.Subject.UID, map[string]any{"unit": unit, "revision": rec.Revision}, unchanged(rec))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	cur, err := op.BackupFile(etcPath)
	if err != nil {
		return fail(err)
	}
	var undo []journal.Step
	if wasActive {
		undo = append(undo, journal.Step{Kind: journal.UnitStart, Unit: unit})
	}
	undo = append(undo, journal.Step{Kind: journal.UnitsReload}, cur)
	if wasActive {
		undo = append(undo, journal.Step{Kind: journal.UnitStop, Unit: unit})
	}
	if err := op.Undo(c.Ctx, undo...); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if wasActive {
		if _, err := m.Units.Stop(c.Ctx, unit); err != nil {
			return fail(err)
		}
	}
	if path.Dir(ub.Path) == m.UnitFiles.Dir() {
		err = m.UnitFiles.Write(unit, text, 0o644)
	} else {
		err = m.UnitFiles.Remove(unit) // the original lives in /lib; drop our override
	}
	if err != nil {
		return fail(err)
	}
	if err := m.Units.Reload(c.Ctx); err != nil {
		return fail(err)
	}
	if wasActive {
		if _, err := m.Units.Start(c.Ctx, unit); err != nil {
			return fail(err)
		}
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	err = op.Commit(c.Ctx, func(tx port.Tx) error {
		rec.Origin = svc.OriginManaged
		rec.Unit = unitName(name)
		rec.State = svc.StatePrepared
		rec.UnitDigest = ""
		rec.UpdatedAt = m.Env.Now().Unix()
		if err := tx.PutService(rec, rec.Revision); err != nil {
			return err
		}
		return tx.DeleteUnitBackup(name)
	})
	if err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "service.restored", name, unit)
	return api.OpResult{OpID: op.ID(), Message: "original unit " + unit + " restored"}, nil
}
