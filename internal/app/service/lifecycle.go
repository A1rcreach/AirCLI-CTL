package service

import (
	"context"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// serviceDirs lists the directories a spec needs, parents first.
func (m *Module) serviceDirs(s svc.Spec) []string {
	root := m.Env.Layout.Root
	target := svc.TargetDir(root, s)
	set := map[string]bool{}
	add := func(rel string) {
		if rel == "" || rel == "." {
			return
		}
		cur := target
		for _, c := range strings.Split(rel, "/") {
			cur = path.Join(cur, c)
			set[cur] = true
		}
	}
	for _, d := range s.Directories {
		add(d)
	}
	add(s.WorkingDirectory)
	for _, v := range s.EnvironmentPaths {
		add(v)
	}
	subs := make([]string, 0, len(set))
	for d := range set {
		subs = append(subs, d)
	}
	sort.Slice(subs, func(i, j int) bool {
		if strings.Count(subs[i], "/") != strings.Count(subs[j], "/") {
			return strings.Count(subs[i], "/") < strings.Count(subs[j], "/")
		}
		return subs[i] < subs[j]
	})
	return append([]string{m.Env.Layout.Kind(s.Kind), target}, subs...)
}

func (m *Module) create(c *kit.Call) (any, error) {
	p := c.Params.(*api.ServiceCreateParams)
	s := svc.Spec{Name: p.Name, Kind: p.Kind, Description: p.Description, ExecStart: p.ExecStart,
		Directories: p.Directories, WorkingDirectory: p.WorkingDirectory, EnvironmentPaths: p.EnvironmentPaths,
		Environment: p.Environment, Restart: p.Restart}
	if err := validate.ServiceName(s.Name); err != nil {
		return nil, err
	}
	if reserved(s.Name) {
		return nil, kit.Invalid("service names starting with airctl are reserved")
	}
	existing, _, err := m.load(c.Ctx, s.Name)
	update := err == nil
	if err != nil && api.AsError(err).Code != api.CodeNotFound {
		return nil, err
	}
	if !update && c.Grant.Resource.Service != nil {
		return nil, kit.Conflict("service %s changed after authorization", s.Name)
	}
	if update && c.Grant.Resource.Service == nil {
		return nil, kit.Conflict("service %s was created after authorization", s.Name)
	}
	if update {
		if existing.Origin != svc.OriginManaged && existing.Origin != svc.OriginAdopted {
			return nil, kit.Conflict("service %s is a registration; it cannot carry a spec", s.Name)
		}
		if existing.State == svc.StateInstalled {
			return nil, kit.Conflict("service %s is installed; uninstall it before changing its spec", s.Name)
		}
		if err := kit.Stale(c.Grant, existing.Revision); err != nil {
			return nil, err
		}
		if existing.Kind != s.Kind {
			return nil, kit.Conflict("service %s has kind %s", s.Name, existing.Kind)
		}
		s.User, s.Group = existing.Spec.User, existing.Spec.Group // keep the approved identity
	}
	s.Normalize(m.Env.OpsUser, m.Env.OpsGroup)
	if err := s.Validate(); err != nil {
		return nil, err
	}
	// An existing unit of the same name is only acceptable to an admin, who
	// adopts it before install; install re-checks either way.
	if !update && !c.Grant.Full() {
		if err := m.unitFree(c.Ctx, unitName(s.Name)); err != nil {
			return nil, err
		}
	}
	opsUID, opsGID, err := m.opsIDs()
	if err != nil {
		return nil, err
	}
	dirs := m.serviceDirs(s)
	var missing []string
	for _, d := range dirs {
		ok, err := m.Files.Exists(d)
		if err != nil {
			return nil, err
		}
		if !ok {
			missing = append(missing, d)
		}
	}
	check := func(tx port.Tx) error {
		cur, err := tx.GetService(s.Name)
		switch {
		case update && err == nil && cur.Revision == existing.Revision:
			return nil
		case !update && errors.Is(err, port.ErrNotFound):
			return nil
		case err != nil && !errors.Is(err, port.ErrNotFound):
			return err
		}
		return kit.Conflict("service %s changed concurrently", s.Name)
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceCreate), s.Name, c.Subject.UID, s, check)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	rev := make([]string, len(missing))
	for i := range missing {
		rev[i] = missing[len(missing)-1-i]
	}
	if len(rev) > 0 {
		if err := op.Undo(c.Ctx, journal.Step{Kind: journal.RemoveDirs, Paths: rev}); err != nil {
			return fail(err)
		}
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	target := svc.TargetDir(m.Env.Layout.Root, s)
	for _, d := range dirs {
		mode, uid := uint32(layout.ServiceSubMode), opsUID
		switch d {
		case m.Env.Layout.Kind(s.Kind):
			mode, uid = layout.KindMode, 0
		case target:
			mode, uid = layout.ServiceMode, 0
		}
		if err := m.Files.EnsureDir(d, mode, uid, opsGID); err != nil {
			return fail(err)
		}
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	now := m.Env.Now().Unix()
	err = op.Commit(c.Ctx, func(tx port.Tx) error {
		if update {
			existing.Spec = s
			existing.UpdatedAt = now
			return tx.PutService(existing, existing.Revision)
		}
		return tx.PutService(svc.Record{Name: s.Name, Kind: s.Kind, Origin: svc.OriginManaged, Unit: unitName(s.Name),
			Spec: s, State: svc.StatePrepared, CreatedAt: now, UpdatedAt: now}, 0)
	})
	if err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "service.created", s.Name, target)
	msg := "service " + s.Name + " created at " + target
	if update {
		msg = "service " + s.Name + " spec updated"
	}
	return api.OpResult{OpID: op.ID(), Message: msg}, nil
}

// unitFree refuses a unit name that already exists on the system.
func (m *Module) unitFree(ctx context.Context, unit string) error {
	if _, _, err := m.UnitFiles.Read(unit); err == nil {
		return kit.Conflict("unit %s already exists; an admin can adopt it", unit)
	} else if !errors.Is(err, port.ErrNotFound) {
		return err
	}
	st, err := m.Units.Status(ctx, unit)
	if err == nil && st.LoadState != "not-found" {
		return kit.Conflict("unit %s is known to systemd; an admin can adopt it", unit)
	}
	if err != nil && !errors.Is(err, port.ErrNotFound) {
		return err
	}
	return nil
}

func (m *Module) delete(c *kit.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, apps, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := kit.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	if rec.State == svc.StateInstalled {
		return nil, kit.Conflict("service %s is installed; uninstall it first", name)
	}
	if rec.Origin == svc.OriginAdopted {
		return nil, kit.Conflict("service %s is adopted; restore it first", name)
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

// validApproval returns the approval of kind if it is bound to the spec.
func validApproval(apps map[string]svc.Approval, kind string, s svc.Spec) (svc.Approval, bool, bool) {
	a, ok := apps[kind]
	if !ok {
		return a, false, false
	}
	return a, true, a.SpecDigest == svc.Digest(s)
}

func (m *Module) install(c *kit.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, apps, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := kit.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged && rec.Origin != svc.OriginAdopted {
		return nil, kit.Conflict("service %s is a registration and cannot be installed", name)
	}
	s := rec.Spec
	opts := svc.RenderOptions{}
	exception := false
	if s.User != m.Env.OpsUser || s.Group != m.Env.OpsGroup {
		a, has, valid := validApproval(apps, svc.ApprovalRunAs, s)
		if !has {
			return nil, kit.Denied("service %s runs as %s:%s without a run-as approval", name, s.User, s.Group)
		}
		if !valid || a.User != s.User || a.Group != s.Group {
			return nil, kit.Denied("run-as approval of %s does not match the current spec (spec changed after approval); re-approve", name)
		}
		if err := m.checkRunAs(s.User, s.Group); err != nil {
			return nil, err
		}
		exception = true
	}
	if _, has, valid := validApproval(apps, svc.ApprovalSandbox, s); has {
		if !valid {
			return nil, kit.Denied("sandbox approval of %s does not match the current spec; re-approve", name)
		}
		opts.AllowNewPrivileges = true
		exception = true
	}
	if exception {
		// M2: an exception service must run a binary only root controls,
		// from a directory its group cannot rewrite.
		if err := m.Files.AssertSealedChain(svc.BinaryPath(m.Env.Layout.Root, s)); err != nil {
			return nil, kit.Unsafe("exception service binary is not sealed: %v", err)
		}
		fi, err := m.Files.Stat(svc.TargetDir(m.Env.Layout.Root, s))
		if err != nil {
			return nil, err
		}
		if fi.Mode&0o022 != 0 || fi.UID != 0 {
			return nil, kit.Unsafe("exception service directory must be root-owned and not group/other writable (mode %o)", fi.Mode)
		}
	}
	text := []byte(svc.RenderUnit(m.Env.Layout.Root, s, opts))
	mode := uint32(0o644)
	if svc.HasSecret(s) {
		mode = 0o600
	}
	unit := rec.Unit
	if rec.Origin == svc.OriginManaged && rec.State != svc.StateInstalled {
		if err := m.unitFree(c.Ctx, unit); err != nil {
			return nil, err
		}
	}
	if err := m.UnitFiles.Verify(c.Ctx, unit, text); err != nil {
		return nil, kit.Invalid("%v", err)
	}
	before, err := m.Units.Status(c.Ctx, unit)
	if err != nil && !errors.Is(err, port.ErrNotFound) {
		return nil, err
	}
	wasActive := before.ActiveState == "active" || before.ActiveState == "activating" || before.ActiveState == "reloading"
	wasEnabled := before.UnitFileState == "enabled"
	digest := svc.TextDigest(text)
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceInstall), name, c.Subject.UID, map[string]any{"unit": unit, "digest": digest, "revision": rec.Revision}, unchanged(rec))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	unitPath := path.Join(m.UnitFiles.Dir(), unit)
	restore, err := op.BackupFile(unitPath)
	if err != nil {
		return fail(err)
	}
	steps := []journal.Step{{Kind: journal.UnitsReload}, restore}
	if !wasEnabled {
		steps = append(steps, journal.Step{Kind: journal.UnitDisable, Unit: unit})
	}
	if wasActive {
		// The old definition was running: restart it after restoring.
		steps = append([]journal.Step{{Kind: journal.UnitStart, Unit: unit}}, steps...)
		steps = append(steps, journal.Step{Kind: journal.UnitStop, Unit: unit})
	} else {
		steps = append(steps, journal.Step{Kind: journal.UnitStop, Unit: unit})
	}
	if err := op.Undo(c.Ctx, steps...); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.UnitFiles.Write(unit, text, mode); err != nil {
		return fail(err)
	}
	if err := m.Units.Reload(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.Units.Enable(c.Ctx, unit); err != nil {
		return fail(err)
	}
	if wasActive {
		_, err = m.Units.Restart(c.Ctx, unit)
	} else {
		_, err = m.Units.Start(c.Ctx, unit)
	}
	if err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	st, err := m.Units.Status(c.Ctx, unit)
	if err != nil {
		return fail(err)
	}
	if st.ActiveState != "active" && st.ActiveState != "activating" {
		return fail(kit.Errorf(api.CodeUnit, "unit %s is %s/%s after start", unit, st.ActiveState, st.SubState))
	}
	err = op.Commit(c.Ctx, func(tx port.Tx) error {
		rec.State = svc.StateInstalled
		rec.UnitDigest = digest
		rec.Spec.Desired.State, rec.Spec.Desired.Enabled = svc.RunRunning, svc.Bool(true)
		rec.UpdatedAt = m.Env.Now().Unix()
		return tx.PutService(rec, rec.Revision)
	})
	if err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "service.installed", name, unit)
	return api.OpResult{OpID: op.ID(), Message: fmt.Sprintf("service %s installed (%s %s)", name, unit, st.ActiveState)}, nil
}

func (m *Module) lifecycle(which api.Op) kit.Handler {
	return func(c *kit.Call) (any, error) {
		name := c.Params.(*api.NameParams).Name
		rec, _, err := m.load(c.Ctx, name)
		if err != nil {
			return nil, err
		}
		if err := kit.Stale(c.Grant, rec.Revision); err != nil {
			return nil, err
		}
		unit := rec.Unit
		if unit == "" {
			return nil, kit.Conflict("service %s has no unit", name)
		}
		if rec.Origin == svc.OriginManaged && rec.State != svc.StateInstalled {
			return nil, kit.Conflict("service %s is not installed", name)
		}
		before, err := m.Units.Status(c.Ctx, unit)
		if err != nil {
			return nil, err
		}
		active := before.ActiveState == "active" || before.ActiveState == "activating"
		op, err := m.Journal.Begin(c.Ctx, string(which), name, c.Subject.UID, map[string]any{"unit": unit}, nil)
		if err != nil {
			return nil, err
		}
		c.OpID = op.ID()
		fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
		var undo []journal.Step
		switch which {
		case api.OpServiceStart, api.OpServiceRestart:
			if !active {
				undo = append(undo, journal.Step{Kind: journal.UnitStop, Unit: unit})
			}
		case api.OpServiceStop:
			if active {
				undo = append(undo, journal.Step{Kind: journal.UnitStart, Unit: unit})
			}
		case api.OpServiceDisable:
			if before.UnitFileState == "enabled" {
				undo = append(undo, journal.Step{Kind: journal.UnitEnable, Unit: unit})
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
			_, err = m.Units.Start(c.Ctx, unit)
		case api.OpServiceStop:
			_, err = m.Units.Stop(c.Ctx, unit)
		case api.OpServiceRestart:
			_, err = m.Units.Restart(c.Ctx, unit)
		case api.OpServiceDisable:
			err = m.Units.Disable(c.Ctx, unit)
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
		st, _ := m.Units.Status(c.Ctx, unit)
		verb := strings.TrimPrefix(string(which), "service.")
		m.publish(c.Ctx, "service."+verb, name, st.ActiveState+"/"+st.SubState)
		return api.OpResult{OpID: op.ID(), Message: fmt.Sprintf("%s %s: %s/%s (%s)", verb, unit, st.ActiveState, st.SubState, st.UnitFileState)}, nil
	}
}

func (m *Module) uninstall(c *kit.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := kit.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged {
		return nil, kit.Conflict("service %s is %s; use restore for adopted units", name, rec.Origin)
	}
	if rec.State != svc.StateInstalled {
		return nil, kit.Conflict("service %s is not installed", name)
	}
	unit := rec.Unit
	before, err := m.Units.Status(c.Ctx, unit)
	if err != nil && !errors.Is(err, port.ErrNotFound) {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceUninstall), name, c.Subject.UID, map[string]any{"unit": unit, "revision": rec.Revision}, unchanged(rec))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	restore, err := op.BackupFile(path.Join(m.UnitFiles.Dir(), unit))
	if err != nil {
		return fail(err)
	}
	var undo []journal.Step
	if before.ActiveState == "active" || before.ActiveState == "activating" {
		undo = append(undo, journal.Step{Kind: journal.UnitStart, Unit: unit})
	}
	if before.UnitFileState == "enabled" {
		undo = append(undo, journal.Step{Kind: journal.UnitEnable, Unit: unit})
	}
	undo = append(undo, journal.Step{Kind: journal.UnitsReload}, restore)
	if err := op.Undo(c.Ctx, undo...); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if _, err := m.Units.Stop(c.Ctx, unit); err != nil && !errors.Is(err, port.ErrNotFound) {
		return fail(err)
	}
	if err := m.Units.Disable(c.Ctx, unit); err != nil && !errors.Is(err, port.ErrNotFound) {
		return fail(err)
	}
	if err := m.UnitFiles.Remove(unit); err != nil {
		return fail(err)
	}
	if err := m.Units.Reload(c.Ctx); err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	err = op.Commit(c.Ctx, func(tx port.Tx) error {
		rec.State = svc.StatePrepared
		rec.UnitDigest = ""
		rec.UpdatedAt = m.Env.Now().Unix()
		return tx.PutService(rec, rec.Revision)
	})
	if err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "service.uninstalled", name, unit)
	return api.OpResult{OpID: op.ID(), Message: "service " + name + " uninstalled (record and data kept)"}, nil
}
