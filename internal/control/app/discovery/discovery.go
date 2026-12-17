// Package discovery is the control service's Docker discovery: every
// pass it reads what the docker runtime lists (state.candidates) and the
// service records, plans with control/domain/discovery what to register,
// refresh and remove, keeps its bookkeeping (when each object was first
// seen, since when each automatic registration's object is missing) and
// runs each step as its own request (service.discovery.sync, principal
// system:discovery: authorized, audited and planned like any request).
// Admins read the verdicts (service.discovery.pending), keep discovery
// off an object (service.discovery.ignore) and run a pass now
// (service.discovery.run). The settings discovery.docker.* steer it.
package discovery

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dd "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/discovery"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Every is the period of discovery's passes.
const Every = 30 * time.Second

// Repo is what the module persists: its ignore list and bookkeeping.
type Repo = port.DiscoveryRepo

// Machine lists the runtimes' objects (the host agent's state.candidates).
type Machine interface {
	Candidates(ctx context.Context) (api.CandidatesResult, error)
}

// Records lists the service records (control/app/service).
type Records interface {
	List(ctx context.Context) ([]svc.Record, error)
}

// SettingReader reads the discovery settings (control/app/setting).
type SettingReader interface {
	Int(ctx context.Context, key ds.Key) (int64, error)
	Bool(ctx context.Context, key ds.Key) (bool, error)
	Enum(ctx context.Context, key ds.Key) (string, error)
	List(ctx context.Context, key ds.Key) ([]string, error)
}

// Module is the discovery module of the control plane.
type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Machine  Machine
	Records  Records
	Values   SettingReader
	Requests module.Requests
	Log      *slog.Logger

	pass    sync.Mutex
	mu      sync.Mutex
	lastRun int64
}

// Name is the module name.
func (m *Module) Name() string { return "discovery" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	admin := policy.AdminOnly
	return []module.OpDef{
		{Op: api.OpServiceDiscoveryPending, Class: admin, Effect: module.Read, Resource: module.NoResource, Handler: m.pending},
		{Op: api.OpServiceDiscoveryIgnore, Class: admin, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: module.NoResource, Handler: m.ignore},
		{Op: api.OpServiceDiscoveryRun, Class: admin, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: module.NoResource, Handler: m.run},
	}
}

// Run passes every Every until ctx ends.
func (m *Module) Run(ctx context.Context) {
	for {
		if _, err := m.Pass(ctx); err != nil && m.Log != nil {
			m.Log.Warn("docker discovery pass", "err", err)
		}
		t := time.NewTimer(Every)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// view is one plan with what it was made from.
type view struct {
	in      dd.Input
	plan    dd.Plan
	claims  map[string]svc.Record
	ignored []string
}

// settings reads discovery's settings.
func (m *Module) settings(ctx context.Context) (dd.Settings, error) {
	s := dd.Defaults()
	mode, err := m.Values.Enum(ctx, Mode)
	if err != nil {
		return s, err
	}
	s.Mode = dd.Mode(mode)
	if s.StableSeconds, err = m.Values.Int(ctx, StableSeconds); err != nil {
		return s, err
	}
	if s.ExcludeNames, err = m.Values.List(ctx, ExcludeNames); err != nil {
		return s, err
	}
	if s.IncludeStopped, err = m.Values.Bool(ctx, IncludeStopped); err != nil {
		return s, err
	}
	s.GCGraceMinutes, err = m.Values.Int(ctx, GCGraceMinutes)
	return s, err
}

// look makes the plan of now (no change anywhere).
func (m *Module) look(ctx context.Context) (view, error) {
	var v view
	st, err := m.settings(ctx)
	if err != nil {
		return v, err
	}
	cands, err := m.Machine.Candidates(ctx)
	if err != nil {
		return v, err
	}
	recs, err := m.Records.List(ctx)
	if err != nil {
		return v, err
	}
	var seen, missing map[string]int64
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		if v.ignored, err = r.IgnoredObjects(); err != nil {
			return err
		}
		seen, missing, err = r.DiscoveryBookkeeping()
		return err
	}); err != nil {
		return v, err
	}
	v.in = dd.Input{Now: m.Env.Clock.Now().Unix(), Settings: st, Listed: listed(cands), Objects: objects(cands),
		Ignored: v.ignored, FirstSeen: seen, Missing: missing}
	v.claims = map[string]svc.Record{}
	for _, r := range recs {
		v.in.Names = append(v.in.Names, r.Name())
		if d := r.Spec.Runtime.Docker; d != nil {
			v.claims[r.Name()] = r
			v.in.Claims = append(v.in.Claims, dd.Claim{Service: r.Name(), Origin: string(r.Origin), Project: d.Project, Container: d.Container,
				ID: d.ID, Anchors: r.Monitor.Anchors, Auto: r.Auto, Pinned: r.Pinned})
		}
	}
	v.plan = dd.Make(v.in)
	return v, nil
}

// listed reports whether the docker runtime's objects were listed.
func listed(c api.CandidatesResult) bool {
	return slices.ContainsFunc(c.Runtimes, func(r api.CandidateRuntime) bool { return r.Kind == string(svc.RuntimeDocker) && r.Listed })
}

// objects are the docker candidates as the planner sees them.
func objects(c api.CandidatesResult) []dd.Object {
	out := []dd.Object{}
	for _, x := range c.Candidates {
		d := x.Docker
		if x.Ref.Docker == nil || d == nil {
			continue
		}
		o := dd.Object{Image: d.Image, Status: d.Status, ExitCode: d.ExitCode, Restart: d.Restart, AutoRemove: d.AutoRemove,
			Oneoff: d.Oneoff, Created: d.Created, Labels: d.Labels, WorkingDir: d.WorkingDir, ConfigFiles: d.ConfigFiles, Binds: d.Binds}
		switch x.Source {
		case "compose":
			o.Kind, o.Name = dd.KindProject, x.Ref.Docker.Project
			for _, mb := range d.Members {
				o.Members = append(o.Members, dd.Member{Name: mb.Name, ID: mb.ID, Status: mb.Status, ExitCode: mb.ExitCode, Restart: mb.Restart})
			}
		case "container":
			o.Kind, o.Name, o.ID, o.Project = dd.KindContainer, x.Ref.Docker.Name, x.Ref.Docker.ID, d.Project
		default:
			continue
		}
		out = append(out, o)
	}
	return out
}

// Pass runs one pass: plan, keep the bookkeeping, run the steps (mode
// off runs none; only auto registers).
func (m *Module) Pass(ctx context.Context) (api.DiscoveryRunResult, error) {
	m.pass.Lock()
	defer m.pass.Unlock()
	res := api.DiscoveryRunResult{Registered: []string{}, Refreshed: []string{}, Removed: []string{}, Errors: []string{}}
	v, err := m.look(ctx)
	if err != nil {
		return res, err
	}
	res.Mode, res.Ready = string(v.in.Settings.Mode), v.in.Listed
	for _, it := range v.plan.Items {
		switch it.Outcome {
		case dd.OutcomePending:
			res.Pending++
		case dd.OutcomeSkipped:
			res.Skipped++
		}
	}
	if err := m.Store.Write(ctx, func(r Repo) error { return r.PutDiscoveryBookkeeping(v.plan.FirstSeen, v.plan.Missing) }); err != nil {
		return res, err
	}
	m.mu.Lock()
	m.lastRun = v.in.Now
	m.mu.Unlock()
	if v.in.Settings.Mode == dd.ModeOff {
		return res, nil
	}
	step := func(action, service, object string, rev int64) error {
		return module.Internal(ctx, m.Requests, module.InternalCaller(module.DiscoveryPrincipal), m.Env.IDs.New(), api.OpServiceDiscoverySync,
			api.ServiceDiscoverySyncParams{Action: action, Service: service, Object: object, Revision: rev})
	}
	fail := func(what string, err error) { res.Errors = append(res.Errors, what+": "+err.Error()) }
	for _, it := range v.plan.Register {
		if err := step(api.SyncRegister, it.Service, it.Key(), 0); err != nil {
			fail(it.Key(), err)
			continue
		}
		res.Registered = append(res.Registered, it.Service)
	}
	for _, r := range v.plan.Refresh {
		rec := v.claims[r.Service]
		if err := step(api.SyncRefresh, r.Service, claimKey(rec), rec.Revision); err != nil {
			fail(r.Service, err)
			continue
		}
		res.Refreshed = append(res.Refreshed, r.Service)
	}
	for _, g := range v.plan.Gone {
		if !g.Collect {
			continue
		}
		rec := v.claims[g.Service]
		if err := step(api.SyncCollect, g.Service, claimKey(rec), rec.Revision); err != nil {
			fail(g.Service, err)
			continue
		}
		res.Removed = append(res.Removed, g.Service)
	}
	return res, nil
}

// claimKey is the object key of a docker service's record.
func claimKey(r svc.Record) string {
	d := r.Spec.Runtime.Docker
	if d.Project != "" {
		return "compose/" + d.Project
	}
	return "container/" + d.Container
}

func (m *Module) run(c *module.Call) (any, error) { return m.Pass(c.Ctx) }

// pending answers the verdict of every object now, and the automatic
// registrations whose object is gone.
func (m *Module) pending(c *module.Call) (any, error) {
	v, err := m.look(c.Ctx)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	last := m.lastRun
	m.mu.Unlock()
	res := api.DiscoveryPendingResult{Mode: string(v.in.Settings.Mode), Ready: v.in.Listed, LastRun: last, Items: []api.DiscoveryPendingItem{}}
	for _, it := range v.plan.Items {
		x := api.DiscoveryPendingItem{Key: it.Key(), Kind: it.Kind, Name: it.Name, Service: it.Service, Outcome: it.Outcome, Rule: it.Rule,
			Reason: it.Reason, Status: it.Status, Image: it.Image, Anchors: it.Anchors(), StableAt: it.StableAt}
		for _, mb := range it.Members {
			x.Members = append(x.Members, mb.Name)
		}
		res.Items = append(res.Items, x)
	}
	for _, g := range v.plan.Gone {
		rec := v.claims[g.Service]
		x := api.DiscoveryPendingItem{Key: claimKey(rec), Kind: dd.KindContainer, Service: g.Service, Outcome: dd.OutcomeRegistered,
			Rule: dd.RuleClaimed, Status: "gone", Anchors: append([]string{}, rec.Monitor.Anchors...), MissingSince: g.Since}
		if d := rec.Spec.Runtime.Docker; d.Project != "" {
			x.Kind, x.Name = dd.KindProject, d.Project
		} else {
			x.Name = d.Container
		}
		switch {
		case v.in.Settings.Mode != dd.ModeOff && rec.Collectable():
			x.Reason = "its object is gone: the registration is removed once the grace passes"
		default:
			x.Reason = "its object is gone: an admin decides (the service was taken over or discovery is off)"
		}
		res.Items = append(res.Items, x)
	}
	return res, nil
}

// ignore keeps discovery off an object or lets it back on.
func (m *Module) ignore(c *module.Call) (any, error) {
	p := c.Params.(*api.DiscoveryIgnoreParams)
	if _, _, err := dd.ParseKey(p.Key); err != nil {
		return nil, err
	}
	res := api.DiscoveryIgnoreResult{}
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		var err error
		if p.Unignore {
			err = r.UnignoreObject(p.Key)
		} else {
			err = r.IgnoreObject(p.Key, c.Caller.User, m.Env.Clock.Now().Unix())
		}
		if err != nil {
			return err
		}
		res.Ignored, err = r.IgnoredObjects()
		return err
	})
	return res, err
}
