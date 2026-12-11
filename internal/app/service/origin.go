package service

import (
	"errors"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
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
