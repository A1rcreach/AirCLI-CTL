package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// specFromAPI converts the wire contract into the domain contract. Both
// carry identical JSON tags (a parity test guards that), so the
// conversion is a strict JSON round trip.
func specFromAPI(a api.ServiceSpec) (svc.Spec, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return svc.Spec{}, err
	}
	var s svc.Spec
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return svc.Spec{}, fault.New(fault.Invalid, "invalid service contract: %v", err)
	}
	return s, nil
}

// SpecToAPI converts the domain contract into the wire contract.
func SpecToAPI(s svc.Spec) api.ServiceSpec {
	b, _ := json.Marshal(s)
	var a api.ServiceSpec
	_ = json.Unmarshal(b, &a)
	return a
}

// serviceDirs lists the directories a spec needs, parents first.
func (m *Module) serviceDirs(s svc.Spec) []string {
	target := svc.TargetDir(m.Env.Layout.Root, s)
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
	for _, d := range s.Unit.ReadWritePaths {
		add(d)
	}
	add(s.Exec.WorkingDir)
	for _, v := range s.Exec.EnvPaths {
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

// missingDirs returns the directories of s that do not exist yet.
func (m *Module) missingDirs(s svc.Spec) ([]string, error) {
	var missing []string
	for _, d := range m.serviceDirs(s) {
		ok, err := m.Files.Exists(d)
		if err != nil {
			return nil, err
		}
		if !ok {
			missing = append(missing, d)
		}
	}
	return missing, nil
}

// undoDirs registers the removal of the directories about to be created.
func undoDirs(c *module.Call, op *journal.Op, missing []string) error {
	if len(missing) == 0 {
		return nil
	}
	rev := make([]string, len(missing))
	for i := range missing {
		rev[i] = missing[len(missing)-1-i]
	}
	return op.Undo(c.Ctx, journal.RemoveDirs(rev))
}

// ensureDirs creates the service directories: the kind and service
// directories root-owned, the subdirectories writable by the ops group.
func (m *Module) ensureDirs(s svc.Spec) error {
	opsUID, opsGID, err := m.opsIDs()
	if err != nil {
		return err
	}
	target := svc.TargetDir(m.Env.Layout.Root, s)
	for _, d := range m.serviceDirs(s) {
		mode, uid := uint32(layout.ServiceSubMode), opsUID
		switch d {
		case m.Env.Layout.Kind(s.Kind):
			mode, uid = layout.KindMode, 0
		case target:
			mode, uid = layout.ServiceMode, 0
		}
		if err := m.Files.EnsureDir(d, mode, uid, opsGID); err != nil {
			return err
		}
	}
	return nil
}

// checkSpec validates a normalized contract for origin, including the
// checks that need the system (run-as identity) or the facts (auto).
func (m *Module) checkSpec(s svc.Spec, origin svc.Origin, approvals []string) error {
	if err := s.Validate(origin); err != nil {
		return err
	}
	if origin != svc.OriginRegistered && (s.Run.User != m.Env.OpsUser || s.Run.Group != m.Env.OpsGroup) {
		if err := account.CheckRunAs(m.Directory, s.Run.User, s.Run.Group); err != nil {
			return err
		}
	}
	if s.Desired.Policy == svc.PolicyAuto && !svc.Proposed(s, origin, approvals, 0, m.Env.Ops()).Plain {
		return fault.New(fault.Denied, "policy auto is only for plain managed services (ops identity, strict hardening, no exceptions, not kind system)")
	}
	return nil
}

// unitFree refuses a unit name the runtime already knows.
func (m *Module) unitFree(ctx context.Context, b port.Backend, unit string) error {
	o, err := b.Observe(ctx, svc.Spec{Unit: svc.UnitConfig{Name: unit}})
	if err != nil {
		return err
	}
	if o.Present || o.ArtifactDigest != "" {
		return fault.New(fault.Conflict, "unit %s already exists; an admin can adopt it", unit)
	}
	return nil
}

func (m *Module) create(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceCreateParams)
	s, err := specFromAPI(p.ServiceSpec)
	if err != nil {
		return nil, err
	}
	if reserved(s.Name) {
		return nil, fault.New(fault.Invalid, "service names starting with airctl are reserved")
	}
	s.Normalize(svc.OriginManaged, m.Env.Ops())
	if err := m.checkSpec(s, svc.OriginManaged, nil); err != nil {
		return nil, err
	}
	if c.Grant.Resource.Service != nil {
		return nil, fault.New(fault.Conflict, "service %s already exists; use service update to change its contract", s.Name)
	}
	b, err := m.Backends.For(s.Backend)
	if err != nil {
		return nil, err
	}
	// An existing unit of the same name is only acceptable to an admin, who
	// adopts it before install; install re-checks either way.
	if !c.Grant.Full() {
		if err := m.unitFree(c.Ctx, b, s.Unit.Name); err != nil {
			return nil, err
		}
	}
	missing, err := m.missingDirs(s)
	if err != nil {
		return nil, err
	}
	check := func(tx Repo) error {
		if _, err := tx.GetService(s.Name); err == nil {
			return fault.New(fault.Conflict, "service %s was created concurrently", s.Name)
		} else if !errors.Is(err, fault.NotFound) {
			return err
		}
		return nil
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceCreate), s.Name, c.Subject.UID, s, check)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	if err := undoDirs(c, op, missing); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.ensureDirs(s); err != nil {
		return fail(err)
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	now := m.Env.Now().Unix()
	err = m.Journal.Commit(c.Ctx, op, func(tx Repo) error {
		return tx.PutService(svc.Record{Spec: s, Origin: svc.OriginManaged, CreatedAt: now, UpdatedAt: now}, 0)
	})
	if err != nil {
		return fail(err)
	}
	target := svc.TargetDir(m.Env.Layout.Root, s)
	m.publish(c.Ctx, api.EventServiceCreated, s.Name, target)
	return api.OpResult{OpID: op.ID(), Message: "service " + s.Name + " created at " + target}, nil
}

// update replaces the contract of an existing service (compare-and-swap
// on the revision). Name, kind, backend and unit are fixed. An installed
// service keeps running its installed artifact until the next install.
func (m *Module) update(c *module.Call) (any, error) {
	p := c.Params.(*api.ServiceUpdateParams)
	s, err := specFromAPI(p.Spec)
	if err != nil {
		return nil, err
	}
	rec, apps, err := m.load(c.Ctx, s.Name)
	if err != nil {
		return nil, err
	}
	if err := module.Stale(c.Grant, rec.Revision); err != nil {
		return nil, err
	}
	if p.Revision != 0 && p.Revision != rec.Revision {
		return nil, fault.New(fault.Conflict, "service %s is at revision %d, not %d", s.Name, rec.Revision, p.Revision)
	}
	s.Normalize(rec.Origin, m.Env.Ops())
	old := rec.Spec
	switch {
	case s.Kind != old.Kind:
		return nil, fault.New(fault.Conflict, "service %s has kind %s; the kind cannot change", s.Name, old.Kind)
	case s.Backend != old.Backend:
		return nil, fault.New(fault.Conflict, "service %s has backend %s; the backend cannot change", s.Name, old.Backend)
	case s.Unit.Name != old.Unit.Name:
		return nil, fault.New(fault.Conflict, "service %s has unit %q; the unit cannot change", s.Name, old.Unit.Name)
	}
	if err := m.checkSpec(s, rec.Origin, apps.Kinds()); err != nil {
		return nil, err
	}
	var missing []string
	if rec.Origin != svc.OriginRegistered {
		if missing, err = m.missingDirs(s); err != nil {
			return nil, err
		}
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpServiceUpdate), s.Name, c.Subject.UID, s, unchanged(rec))
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	if err := undoDirs(c, op, missing); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if rec.Origin != svc.OriginRegistered {
		if err := m.ensureDirs(s); err != nil {
			return fail(err)
		}
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	err = m.Journal.Commit(c.Ctx, op, func(tx Repo) error {
		rec.Spec = s
		rec.UpdatedAt = m.Env.Now().Unix()
		return tx.PutService(rec, rec.Revision)
	})
	if err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, api.EventServiceUpdated, s.Name, "")
	msg := "service " + s.Name + " contract updated"
	if svc.Digest(s) != svc.Digest(old) {
		if len(apps) > 0 {
			msg += "; its approvals no longer match and must be renewed"
		}
		if rec.Installed {
			msg += "; run service install to apply it"
		}
	}
	return api.OpResult{OpID: op.ID(), Message: msg}, nil
}
