package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/unit"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// currentArtifact returns airctl's artifact for name as the backend has it
// now (nil when there is none, or when only a vendor original exists).
func currentArtifact(ctx context.Context, b port.Backend, name string) ([]byte, error) {
	o, err := b.ReadArtifact(ctx, name)
	if errors.Is(err, fault.NotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if o.Vendor {
		return nil, nil
	}
	return o.Body, nil
}

// renderOptions resolves what Render needs beyond the contract: the
// current encrypted file of every credential (override: secret name →
// file, used while a rotation delivers a new version).
func (m *Module) renderOptions(ctx context.Context, s svc.Spec, override map[string]string) (unit.Options, error) {
	o := unit.Options{Root: m.Env.Layout.Root, CredExec: m.Env.CredExec}
	if len(s.Credentials) == 0 {
		return o, nil
	}
	if m.Secrets == nil {
		return o, fmt.Errorf("service %s declares credentials, but no secret store is wired: %w", s.Name, fault.Unsupported)
	}
	paths, err := m.Secrets.Paths(ctx, s.Credentials, override)
	if err != nil {
		return o, err
	}
	o.CredentialPaths = paths
	return o, nil
}

// render renders the artifact a managed or adopted record installs.
func (m *Module) render(ctx context.Context, b port.Backend, s svc.Spec) (port.Artifact, error) {
	opts, err := m.renderOptions(ctx, s, nil)
	if err != nil {
		return port.Artifact{}, err
	}
	return b.Render(s, opts)
}

func (m *Module) delete(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, apps, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := module.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	if rec.Installed {
		return nil, fault.New(fault.Conflict, "service %s is installed; uninstall it first", name)
	}
	if rec.Origin == svc.OriginAdopted {
		return nil, fault.New(fault.Conflict, "service %s is adopted; restore it first", name)
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceDelete), name, c.Subject.UID, map[string]any{"revision": rec.Revision}, unchanged(rec))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	err = op.Commit(c.Ctx, func(tx port.Tx) error {
		for k := range apps {
			if err := tx.DeleteApproval(name, k); err != nil {
				return err
			}
		}
		return tx.DeleteService(name, rec.Revision)
	})
	if err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	m.publish(c.Ctx, "service.deleted", name, "")
	return api.OpResult{OpID: op.ID(), Message: "service " + name + " deleted (data directory kept)"}, nil
}

// approved reports whether an approval of kind exists and is bound to s.
func approved(apps map[string]svc.Approval, kind string, s svc.Spec) (has, valid bool) {
	a, ok := apps[kind]
	return ok, ok && a.SpecDigest == svc.Digest(s)
}

// checkExceptions enforces the approvals a contract needs and, for an
// exception service, that what it runs is sealed (M2).
func (m *Module) checkExceptions(rec svc.Record, apps map[string]svc.Approval) error {
	s, name := rec.Spec, rec.Name()
	exception := false
	if s.Run.User != m.Env.OpsUser || s.Run.Group != m.Env.OpsGroup {
		has, valid := approved(apps, svc.ApprovalRunAs, s)
		if !has {
			return fault.New(fault.Denied, "service %s runs as %s:%s without a run-as approval", name, s.Run.User, s.Run.Group)
		}
		if !valid {
			return fault.New(fault.Denied, "run-as approval of %s does not match the current contract (changed after approval); re-approve", name)
		}
		if err := m.checkRunAs(s.Run.User, s.Run.Group); err != nil {
			return err
		}
		exception = true
	}
	if s.Unit.Hardening == svc.HardeningRelaxed {
		has, valid := approved(apps, svc.ApprovalSandbox, s)
		if !has {
			return fault.New(fault.Denied, "service %s has relaxed hardening without a sandbox approval", name)
		}
		if !valid {
			return fault.New(fault.Denied, "sandbox approval of %s does not match the current contract; re-approve", name)
		}
		exception = true
	}
	if !exception {
		return nil
	}
	if err := m.Files.AssertSealedChain(svc.BinaryPath(m.Env.Layout.Root, s)); err != nil {
		return fault.New(fault.Unsafe, "exception service binary is not sealed: %v", err)
	}
	fi, err := m.Files.Stat(svc.TargetDir(m.Env.Layout.Root, s))
	if err != nil {
		return err
	}
	if fi.Mode&0o022 != 0 || fi.UID != 0 {
		return fault.New(fault.Unsafe, "exception service directory must be root-owned and not group/other writable (mode %o)", fi.Mode)
	}
	return nil
}

func (m *Module) install(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, apps, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := module.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	if rec.Origin == svc.OriginRegistered {
		return nil, fault.New(fault.Conflict, "service %s is a registration and cannot be installed", name)
	}
	if err := m.checkExceptions(rec, apps); err != nil {
		return nil, err
	}
	s := rec.Spec
	b, err := m.backend(rec)
	if err != nil {
		return nil, err
	}
	art, err := m.render(c.Ctx, b, s)
	if err != nil {
		return nil, err
	}
	if rec.Origin == svc.OriginManaged && !rec.Installed {
		if err := m.unitFree(c.Ctx, b, art.Name); err != nil {
			return nil, err
		}
	}
	if err := b.Verify(c.Ctx, art); err != nil {
		return nil, fault.New(fault.Invalid, "%v", err)
	}
	before, err := b.Observe(c.Ctx, s)
	if err != nil {
		return nil, err
	}
	cur, err := currentArtifact(c.Ctx, b, art.Name)
	if err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceInstall), name, c.Subject.UID, map[string]any{"unit": art.Name, "digest": art.Digest, "revision": rec.Revision}, unchanged(rec))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	restore, err := backupArtifact(op, s.Backend, art.Name, cur)
	if err != nil {
		return fail(err)
	}
	// Undo runs last-registered first: stop, (disable), put the old
	// artifact back, (start the old definition again).
	var undo []journal.Step
	if before.Active() {
		undo = append(undo, step(undoStart, s))
	}
	undo = append(undo, restore)
	if before.UnitFileState != "enabled" {
		undo = append(undo, step(undoDisable, s))
	}
	undo = append(undo, step(undoStop, s))
	if err := op.Undo(c.Ctx, undo...); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if err := b.Install(c.Ctx, art); err != nil {
		return fail(err)
	}
	if err := b.SetEnabled(c.Ctx, art.Name, true); err != nil {
		return fail(err)
	}
	if before.Active() {
		_, err = b.Restart(c.Ctx, art.Name)
	} else {
		_, err = b.Start(c.Ctx, art.Name)
	}
	if err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	after, err := b.Observe(c.Ctx, s)
	if err != nil {
		return fail(err)
	}
	if after.ActiveState != "active" && after.ActiveState != "activating" {
		return fail(fault.New(fault.Unit, "unit %s is %s/%s after start", art.Name, after.ActiveState, after.SubState))
	}
	err = op.Commit(c.Ctx, func(tx port.Tx) error {
		rec.Installed = true
		rec.ArtifactDigest = art.Digest
		rec.Spec.Desired.State, rec.Spec.Desired.Enabled = svc.RunRunning, svc.Bool(true)
		rec.UpdatedAt = m.Env.Now().Unix()
		return tx.PutService(rec, rec.Revision)
	})
	if err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "service.installed", name, art.Name)
	return api.OpResult{OpID: op.ID(), Message: fmt.Sprintf("service %s installed (%s %s)", name, art.Name, after.ActiveState)}, nil
}

func (m *Module) lifecycle(which api.Op) module.Handler {
	return func(c *module.Call) (any, error) {
		name := c.Params.(*api.NameParams).Name
		rec, _, err := m.load(c.Ctx, name)
		if err != nil {
			return nil, err
		}
		if err := module.Stale(c.Grant, rec.Revision); err != nil {
			return nil, err
		}
		s := rec.Spec
		unitName := s.Unit.Name
		switch {
		case rec.Origin == svc.OriginRegistered:
			return nil, fault.New(fault.Conflict, "service %s is registered; airctl never changes it", name)
		case unitName == "":
			return nil, fault.New(fault.Conflict, "service %s has no unit", name)
		case rec.Origin == svc.OriginManaged && !rec.Installed:
			return nil, fault.New(fault.Conflict, "service %s is not installed", name)
		}
		b, err := m.backend(rec)
		if err != nil {
			return nil, err
		}
		before, err := b.Observe(c.Ctx, s)
		if err != nil {
			return nil, err
		}
		op, err := m.Journal.Begin(c.Ctx, string(which), name, c.Subject.UID, map[string]any{"unit": unitName}, nil)
		if err != nil {
			return nil, err
		}
		c.OpID = op.ID()
		fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
		var undo []journal.Step
		switch which {
		case api.OpServiceStart, api.OpServiceRestart:
			if !before.Active() {
				undo = append(undo, step(undoStop, s))
			}
		case api.OpServiceStop:
			if before.Active() {
				undo = append(undo, step(undoStart, s))
			}
		case api.OpServiceEnable:
			if before.UnitFileState != "enabled" {
				undo = append(undo, step(undoDisable, s))
			}
		case api.OpServiceDisable:
			if before.UnitFileState == "enabled" {
				undo = append(undo, step(undoEnable, s))
			}
		}
		if err := op.Undo(c.Ctx, undo...); err != nil {
			return fail(err)
		}
		if err := op.Prepared(c.Ctx); err != nil {
			return fail(err)
		}
		switch which {
		case api.OpServiceStart:
			_, err = b.Start(c.Ctx, unitName)
		case api.OpServiceStop:
			_, err = b.Stop(c.Ctx, unitName)
		case api.OpServiceRestart:
			_, err = b.Restart(c.Ctx, unitName)
		case api.OpServiceEnable:
			err = b.SetEnabled(c.Ctx, unitName, true)
		case api.OpServiceDisable:
			err = b.SetEnabled(c.Ctx, unitName, false)
		}
		if err != nil {
			return fail(err)
		}
		if err := op.Applied(c.Ctx); err != nil {
			return fail(err)
		}
		if err := op.Commit(c.Ctx, func(tx port.Tx) error { return m.recordIntent(tx, rec, which) }); err != nil {
			return fail(err)
		}
		after, _ := b.Observe(c.Ctx, s)
		verb := strings.TrimPrefix(string(which), "service.")
		m.publish(c.Ctx, event.Kind("service."+verb), name, after.ActiveState+"/"+after.SubState)
		return api.OpResult{OpID: op.ID(), Message: fmt.Sprintf("%s %s: %s/%s (%s)", verb, unitName, after.ActiveState, after.SubState, after.UnitFileState)}, nil
	}
}

func (m *Module) uninstall(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := module.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged {
		return nil, fault.New(fault.Conflict, "service %s is %s; use restore for adopted units", name, rec.Origin)
	}
	if !rec.Installed {
		return nil, fault.New(fault.Conflict, "service %s is not installed", name)
	}
	s := rec.Spec
	unitName := s.Unit.Name
	b, err := m.backend(rec)
	if err != nil {
		return nil, err
	}
	before, err := b.Observe(c.Ctx, s)
	if err != nil {
		return nil, err
	}
	cur, err := currentArtifact(c.Ctx, b, unitName)
	if err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceUninstall), name, c.Subject.UID, map[string]any{"unit": unitName, "revision": rec.Revision}, unchanged(rec))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	restore, err := backupArtifact(op, s.Backend, unitName, cur)
	if err != nil {
		return fail(err)
	}
	var undo []journal.Step
	if before.Active() {
		undo = append(undo, step(undoStart, s))
	}
	if before.UnitFileState == "enabled" {
		undo = append(undo, step(undoEnable, s))
	}
	undo = append(undo, restore)
	if err := op.Undo(c.Ctx, undo...); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if _, err := b.Stop(c.Ctx, unitName); err != nil && !errors.Is(err, fault.NotFound) {
		return fail(err)
	}
	if err := b.SetEnabled(c.Ctx, unitName, false); err != nil && !errors.Is(err, fault.NotFound) {
		return fail(err)
	}
	if err := b.Remove(c.Ctx, unitName); err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	err = op.Commit(c.Ctx, func(tx port.Tx) error {
		rec.Installed = false
		rec.ArtifactDigest = ""
		rec.UpdatedAt = m.Env.Now().Unix()
		return tx.PutService(rec, rec.Revision)
	})
	if err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "service.uninstalled", name, unitName)
	return api.OpResult{OpID: op.ID(), Message: "service " + name + " uninstalled (record and data kept)"}, nil
}

// recordIntent stores what an airctl lifecycle command means for the
// desired state, in the commit of that command: start/restart → running,
// stop → stopped, enable/disable → enabled or not. Only changes made
// around airctl are drift.
func (m *Module) recordIntent(tx port.Tx, rec svc.Record, which api.Op) error {
	d := rec.Spec.Desired
	switch which {
	case api.OpServiceStart, api.OpServiceRestart:
		d.State = svc.RunRunning
	case api.OpServiceStop:
		d.State = svc.RunStopped
	case api.OpServiceEnable:
		d.Enabled = svc.Bool(true)
	case api.OpServiceDisable:
		d.Enabled = svc.Bool(false)
	}
	same := d.State == rec.Spec.Desired.State && (d.Enabled == rec.Spec.Desired.Enabled ||
		(d.Enabled != nil && rec.Spec.Desired.Enabled != nil && *d.Enabled == *rec.Spec.Desired.Enabled))
	if same {
		return nil
	}
	rec.Spec.Desired = d
	rec.UpdatedAt = m.Env.Now().Unix()
	return tx.PutService(rec, rec.Revision)
}
