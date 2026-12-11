package service

import (
	"errors"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// dbOnly runs a DB-only write as a journaled operation.
func (m *Module) dbOnly(c *module.Call, op api.Op, subject string, plan any, check func(Repo) error, commit func(Repo) error) (string, error) {
	o, err := m.Journal.Begin(c.Ctx, string(op), subject, c.Subject.UID, plan, check)
	if err != nil {
		return "", err
	}
	c.OpID = o.ID()
	if err := m.Journal.Commit(c.Ctx, o, commit); err != nil {
		return "", o.Abort(c.Ctx, err)
	}
	return o.ID(), nil
}

func reason(r string) error {
	if err := validate.Text(r, "reason", 300); err != nil || strings.TrimSpace(r) == "" {
		return fault.New(fault.Invalid, "a reason is required")
	}
	return nil
}

// approveRunAs binds a run-as approval to the current contract. The admin
// names the identity being approved; it must be the contract's.
func (m *Module) approveRunAs(c *module.Call) (any, error) {
	p := c.Params.(*api.ApproveRunAsParams)
	if err := reason(p.Reason); err != nil {
		return nil, err
	}
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	s := rec.Spec
	if rec.Origin != svc.OriginManaged {
		return nil, fault.New(fault.Conflict, "run-as exceptions apply to managed services only")
	}
	if s.Run.User != p.User || s.Run.Group != p.Group {
		return nil, fault.New(fault.Conflict, "service %s runs as %s:%s; update its contract before approving %s:%s", p.Name, s.Run.User, s.Run.Group, p.User, p.Group)
	}
	if s.Run.User == m.Env.OpsUser && s.Run.Group == m.Env.OpsGroup {
		return nil, fault.New(fault.Invalid, "service %s runs as the ops identity; there is nothing to approve", p.Name)
	}
	if err := m.checkRunAs(p.User, p.Group); err != nil {
		return nil, err
	}
	now := m.Env.Now().Unix()
	id, err := m.dbOnly(c, api.OpServiceRunAsApprove, p.Name, p, unchanged(rec), func(tx Repo) error {
		return tx.PutApproval(svc.Approval{Service: p.Name, Kind: svc.ApprovalRunAs, SpecDigest: svc.Digest(s),
			Reason: p.Reason, ApprovedByUID: c.Subject.UID, ApprovedBy: c.Subject.User, CreatedAt: now})
	})
	if err != nil {
		return nil, err
	}
	m.publish(c.Ctx, "service.run_as_approved", p.Name, p.User+":"+p.Group)
	return api.OpResult{OpID: id, Message: "run-as " + p.User + ":" + p.Group + " approved for " + p.Name + " (bound to the current contract)"}, nil
}

// approveSandbox approves the relaxed hardening of the current contract.
func (m *Module) approveSandbox(c *module.Call) (any, error) {
	p := c.Params.(*api.ApproveSandboxParams)
	if err := reason(p.Reason); err != nil {
		return nil, err
	}
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged {
		return nil, fault.New(fault.Conflict, "sandbox exceptions apply to managed services only")
	}
	if rec.Spec.Unit.Hardening != svc.HardeningRelaxed {
		return nil, fault.New(fault.Invalid, "service %s has strict hardening; there is nothing to approve", p.Name)
	}
	now := m.Env.Now().Unix()
	id, err := m.dbOnly(c, api.OpServiceSandboxApprove, p.Name, p, unchanged(rec), func(tx Repo) error {
		return tx.PutApproval(svc.Approval{Service: p.Name, Kind: svc.ApprovalSandbox, SpecDigest: svc.Digest(rec.Spec),
			Reason: p.Reason, ApprovedByUID: c.Subject.UID, ApprovedBy: c.Subject.User, CreatedAt: now})
	})
	if err != nil {
		return nil, err
	}
	m.publish(c.Ctx, "service.sandbox_approved", p.Name, "")
	return api.OpResult{OpID: id, Message: "relaxed hardening approved for " + p.Name + " (bound to the current contract)"}, nil
}

// revoke deletes an approval. An installed service would keep running
// with the revoked exception, so it must be uninstalled first.
func (m *Module) revoke(kind string) module.Handler {
	op := api.OpServiceRunAsRevoke
	if kind == svc.ApprovalSandbox {
		op = api.OpServiceSandboxRevoke
	}
	return func(c *module.Call) (any, error) {
		name := c.Params.(*api.NameParams).Name
		rec, apps, err := m.load(c.Ctx, name)
		if err != nil {
			return nil, err
		}
		if _, ok := apps[kind]; !ok {
			return nil, fault.New(fault.NotFound, "service %s has no %s approval", name, kind)
		}
		if rec.Installed {
			return nil, fault.New(fault.Conflict, "service %s is installed; uninstall it before revoking", name)
		}
		id, err := m.dbOnly(c, op, name, map[string]string{"kind": kind}, unchanged(rec), func(tx Repo) error {
			return tx.DeleteApproval(name, kind)
		})
		if err != nil {
			return nil, err
		}
		m.publish(c.Ctx, event.Kind("service."+kind+"_revoked"), name, "")
		return api.OpResult{OpID: id, Message: kind + " approval revoked for " + name}, nil
	}
}

func (m *Module) register(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceRegisterParams)
	if p.Note != "" {
		if err := validate.Text(p.Note, "note", 300); err != nil {
			return nil, err
		}
	}
	s := svc.Spec{Name: p.Name, Kind: p.Kind, Backend: svc.BackendKind(p.Backend),
		Run:     svc.RunIdentity{User: p.Run.User, Group: p.Run.Group},
		Unit:    svc.UnitConfig{Name: p.Unit},
		Monitor: svc.MonitorScope{Paths: p.Paths, Ports: p.Ports, Containers: p.Containers, ExternalDeps: p.ExternalDeps}}
	s.Normalize(svc.OriginRegistered, m.Env.Ops())
	if err := m.checkSpec(s, svc.OriginRegistered, nil); err != nil {
		return nil, err
	}
	now := m.Env.Now().Unix()
	rec := svc.Record{Spec: s, Origin: svc.OriginRegistered, Note: p.Note, CreatedAt: now, UpdatedAt: now}
	id, err := m.dbOnly(c, api.OpServiceRegister, p.Name, p, nil, func(tx Repo) error {
		if err := m.unitUnclaimed(tx, p.Unit, p.Name); err != nil {
			return err
		}
		return tx.PutService(rec, 0)
	})
	if errors.Is(err, fault.Conflict) {
		return nil, fault.New(fault.Conflict, "service %s already exists", p.Name)
	}
	if err != nil {
		return nil, err
	}
	m.publish(c.Ctx, "service.registered", p.Name, strings.Join(s.Monitor.Paths, ","))
	return api.OpResult{OpID: id, Message: "service " + p.Name + " registered"}, nil
}

// unitUnclaimed refuses a unit already bound to another service record.
func (m *Module) unitUnclaimed(tx Repo, unit, self string) error {
	if unit == "" {
		return nil
	}
	all, err := tx.ListServices()
	if err != nil {
		return err
	}
	for _, r := range all {
		if r.UnitName() == unit && r.Name() != self {
			return fault.New(fault.Conflict, "unit %s already belongs to service %s", unit, r.Name())
		}
	}
	return nil
}

func (m *Module) originalPath(name, sum string) string {
	return path.Join(m.Env.Layout.UnitBackups(), name+"-"+sum[:16]+".service")
}

// adopt saves an external unit's original text so that the next install
// replaces it with the rendered contract and restore can bring it back.
func (m *Module) adopt(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceAdoptParams)
	if err := validate.UnitName(p.Unit); err != nil {
		return nil, err
	}
	if !strings.HasSuffix(p.Unit, ".service") || strings.HasPrefix(p.Unit, "airctl") {
		return nil, fault.New(fault.Invalid, "only non-airctl .service units can be adopted")
	}
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := module.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged || rec.Installed {
		return nil, fault.New(fault.Conflict, "adopt needs a created, not yet installed managed service %s (service create first)", p.Name)
	}
	if rec.Kind() != p.Kind {
		return nil, fault.New(fault.Conflict, "service %s has kind %s", p.Name, rec.Kind())
	}
	b, err := m.backend(rec)
	if err != nil {
		return nil, err
	}
	orig, err := b.ReadArtifact(c.Ctx, p.Unit)
	if errors.Is(err, fault.NotFound) {
		return nil, fault.New(fault.NotFound, "unit %s does not exist", p.Unit)
	}
	if err != nil {
		return nil, fault.New(fault.Unsafe, "%v", err)
	}
	sum := svc.TextDigest(orig.Body)
	backup := m.originalPath(p.Name, sum)
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceAdopt), p.Name, c.Subject.UID, p, func(tx Repo) error {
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
	if err := op.Undo(c.Ctx, journal.RemoveFile(backup)); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.Files.EnsureDir(m.Env.Layout.UnitBackups(), layout.StateMode, 0, 0); err != nil {
		return fail(err)
	}
	_ = m.Files.Remove(backup)
	if err := m.Files.CreateExcl(backup, orig.Body, layout.PrivateFileMode, 0, 0); err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	now := m.Env.Now().Unix()
	err = m.Journal.Commit(c.Ctx, op, func(tx Repo) error {
		rec.Origin = svc.OriginAdopted
		rec.Spec.Unit.Name = p.Unit
		rec.UpdatedAt = now
		if rec.Spec.Desired.Policy == svc.PolicyAuto {
			rec.Spec.Desired.Policy = svc.PolicyApply // auto is for units airctl renders from scratch
		}
		if err := tx.PutService(rec, rec.Revision); err != nil {
			return err
		}
		return tx.PutOriginal(svc.ArtifactOriginal{Service: p.Name, Unit: p.Unit, SHA256: sum, Path: orig.Path, CreatedAt: now})
	})
	if err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "service.adopted", p.Name, p.Unit)
	return api.OpResult{OpID: op.ID(), Message: "unit " + p.Unit + " adopted by " + p.Name + "; original saved (sha256 " + sum[:16] + "…). Run service install to apply the managed unit."}, nil
}

// restore puts back the original saved at adoption; only the original
// recorded in the database is used and its sha256 must match (C2).
func (m *Module) restore(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := module.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginAdopted {
		return nil, fault.New(fault.Conflict, "service %s is not adopted", name)
	}
	var orig svc.ArtifactOriginal
	if err := m.Store.Read(c.Ctx, func(tx Repo) error { var err error; orig, err = tx.GetOriginal(name); return err }); err != nil {
		return nil, err
	}
	text, _, err := m.Files.ReadFile(m.originalPath(name, orig.SHA256), 1<<20)
	if err != nil {
		return nil, fault.New(fault.Unsafe, "saved original of %s is unreadable: %v", orig.Unit, err)
	}
	if svc.TextDigest(text) != orig.SHA256 {
		return nil, fault.New(fault.Unsafe, "saved original of %s does not match the sha256 recorded at adoption; refusing to restore", orig.Unit)
	}
	s := rec.Spec
	b, err := m.backend(rec)
	if err != nil {
		return nil, err
	}
	before, err := b.Observe(c.Ctx, s)
	if err != nil {
		return nil, err
	}
	cur, err := currentArtifact(c.Ctx, b, orig.Unit)
	if err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceRestore), name, c.Subject.UID, map[string]any{"unit": orig.Unit, "revision": rec.Revision}, unchanged(rec))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	back, err := backupArtifact(op, s.Backend, orig.Unit, cur)
	if err != nil {
		return fail(err)
	}
	var undo []journal.Step
	if before.Active() {
		undo = append(undo, step(undoStart, s))
	}
	undo = append(undo, back)
	if before.Active() {
		undo = append(undo, step(undoStop, s))
	}
	if err := op.Undo(c.Ctx, undo...); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if before.Active() {
		if _, err := b.Stop(c.Ctx, orig.Unit); err != nil {
			return fail(err)
		}
	}
	if err := b.Restore(c.Ctx, port.Original{Name: orig.Unit, Body: text, Path: orig.Path}); err != nil {
		return fail(err)
	}
	if before.Active() {
		if _, err := b.Start(c.Ctx, orig.Unit); err != nil {
			return fail(err)
		}
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	err = m.Journal.Commit(c.Ctx, op, func(tx Repo) error {
		rec.Origin = svc.OriginManaged
		rec.Spec.Unit.Name = svc.UnitName(name)
		rec.Installed = false
		rec.ArtifactDigest = ""
		rec.UpdatedAt = m.Env.Now().Unix()
		if err := tx.PutService(rec, rec.Revision); err != nil {
			return err
		}
		return tx.DeleteOriginal(name)
	})
	if err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "service.restored", name, orig.Unit)
	return api.OpResult{OpID: op.ID(), Message: "original unit " + orig.Unit + " restored"}, nil
}
