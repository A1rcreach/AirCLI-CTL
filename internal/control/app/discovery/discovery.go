// Package discovery is the control service's automatic registration,
// the three stages of control/domain/discovery run against the world:
//
//  1. discovery: each Source lists its candidates on its own cadence (the
//     docker source reads state.candidates; a source not due contributes
//     its last listing). Discovery is platform-wide: no service root
//     bounds it.
//  2. resolution: dd.Resolve judges the listings against the service
//     records, the service roots (state.roots), the ignore list and the
//     bookkeeping of earlier passes; it changes nothing.
//  3. storage: only the finals are written: the bookkeeping (when each
//     object was first seen, since when each automatic registration's
//     object is missing) and each register/refresh/collect step as its
//     own request (service.discovery.sync, principal system:discovery:
//     authorized, audited and planned like any request).
//
// Callers holding service.discovery.pending by name read the verdicts
// (claimed, registered, and name-collision items filtered by service.show).
// service.discovery.ignore and service.discovery.run are likewise named
// grants: they act on the unclaimed discovery surface, not on registered
// services, and are not covered by a service.* wildcard.
package discovery

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dd "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/discovery"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

// Tick is how often the loop looks for a due source.
const Tick = 5 * time.Second

// Repo is what the module persists: its ignore list and bookkeeping.
type Repo = port.DiscoveryRepo

// Machine is the host agent as discovery reads it: what the runtimes
// list (state.candidates) and the service roots as configured now
// (state.roots, read per pass).
type Machine interface {
	Candidates(ctx context.Context) (api.CandidatesResult, error)
	Roots(ctx context.Context) (api.StateRootsResult, error)
}

// Records lists the service records and batch-loads their authorization facts
// (control/app/service).
type Records interface {
	List(ctx context.Context) ([]svc.Record, error)
	ServiceFacts(ctx context.Context, names []string) ([]module.ItemFact, error)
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
	sources []Source
	listed  map[string]listed // source → its last listing
}

// listed is a source's last listing and when it was made.
type listed struct {
	at int64
	l  dd.Listing
}

// Name is the module name.
func (m *Module) Name() string { return "discovery" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	explicit := api.OpMeta{Mode: api.ModeAuthorized, ExplicitOnly: true}
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpServiceDiscoveryPending, Meta: explicit, Effect: module.Read, Resource: module.NoResource, ListFilter: m.pendingItems()}, m.pending),
		module.Typed(module.OpDef{Op: api.OpServiceDiscoveryIgnore, Meta: explicit, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: module.NoResource}, m.ignore),
		module.Typed(module.OpDef{Op: api.OpServiceDiscoveryRun, Meta: explicit, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: module.NoResource}, m.run),
	}
}

func claimedDiscoveryService(it api.DiscoveryPendingItem) string {
	if it.Service != "" && (it.Outcome == dd.OutcomeRegistered || it.Rule == dd.RuleClaimed || it.Rule == dd.RuleTaken) {
		return it.Service
	}
	return ""
}

func (m *Module) pendingItems() *module.ListFilter {
	return &module.ListFilter{
		ItemScope: module.ItemScope{
			Op:     api.OpServiceShow,
			Kind:   module.Service,
			NoOpen: true,
		},
		Names: func(res any) []string {
			r, _ := res.(api.DiscoveryPendingResult)
			var names []string
			seen := map[string]bool{}
			for _, it := range r.Items {
				if svcName := claimedDiscoveryService(it); svcName != "" && !seen[svcName] {
					seen[svcName] = true
					names = append(names, svcName)
				}
			}
			return names
		},
		LoadFacts: func(ctx context.Context, res any) ([]module.ItemFact, error) {
			r, _ := res.(api.DiscoveryPendingResult)
			var names []string
			for _, it := range r.Items {
				if svcName := claimedDiscoveryService(it); svcName != "" {
					names = append(names, svcName)
				}
			}
			return m.Records.ServiceFacts(ctx, names)
		},
		Keep: func(res any, keep func(string) bool) any {
			r, _ := res.(api.DiscoveryPendingResult)
			out := make([]api.DiscoveryPendingItem, 0, len(r.Items))
			for _, it := range r.Items {
				svcName := claimedDiscoveryService(it)
				if svcName == "" || keep(svcName) {
					out = append(out, it)
				}
			}
			r.Items = out
			return r
		},
	}
}

// Sources are the registration sources, in resolution order (a key two
// sources list is the first's).
func (m *Module) Sources() []Source {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sources == nil {
		m.sources = []Source{&dockerSource{machine: m.Machine, values: m.Values}}
	}
	return m.sources
}

// Run passes the due sources every Tick until ctx ends.
func (m *Module) Run(ctx context.Context) {
	for {
		if due, err := m.due(ctx); err == nil && len(due) > 0 {
			if _, err := m.passOf(ctx, due); err != nil && m.Log != nil {
				m.Log.Warn("discovery pass", "err", err)
			}
		} else if err != nil && m.Log != nil {
			m.Log.Warn("discovery sources", "err", err)
		}
		t := time.NewTimer(Tick)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// due are the sources due now.
func (m *Module) due(ctx context.Context) (map[string]bool, error) {
	now := m.Env.Clock.Now().Unix()
	out := map[string]bool{}
	for _, s := range m.Sources() {
		d, err := s.Describe(ctx)
		if err != nil {
			return nil, err
		}
		m.mu.Lock()
		last := m.listed[d.Name].at
		m.mu.Unlock()
		if d.Due(now, last) {
			out[d.Name] = true
		}
	}
	return out, nil
}

// view is one resolution with what it was made from.
type view struct {
	in      dd.Input
	res     dd.Resolution
	claims  map[string]svc.Record
	ignored []string
}

// ready is whether every source answered.
func (v view) ready() bool {
	for _, l := range v.in.Listings {
		if !l.Listed {
			return false
		}
	}
	return len(v.in.Listings) > 0
}

// mode is the mode of the first source (the one the result reports).
func (v view) mode() dd.Mode {
	if len(v.in.Listings) == 0 {
		return dd.ModeOff
	}
	return v.in.Listings[0].Policy.Mode
}

// listings is stage 1: the sources in fresh list now (nil = all), the
// others contribute their last listing (or list now if they have none).
func (m *Module) listings(ctx context.Context, fresh map[string]bool) ([]dd.Listing, error) {
	now := m.Env.Clock.Now().Unix()
	out := []dd.Listing{}
	for _, s := range m.Sources() {
		d, err := s.Describe(ctx)
		if err != nil {
			return nil, err
		}
		m.mu.Lock()
		last, ok := m.listed[d.Name]
		m.mu.Unlock()
		if fresh == nil || fresh[d.Name] || !ok {
			l, err := s.List(ctx)
			if err != nil {
				return nil, err
			}
			last = listed{at: now, l: l}
			m.mu.Lock()
			if m.listed == nil {
				m.listed = map[string]listed{}
			}
			m.listed[d.Name] = last
			m.mu.Unlock()
		}
		l := last.l
		l.Source, l.Runtime, l.Policy = d.Name, d.Runtime, d.Policy // the policy of now, even on a cached listing
		out = append(out, l)
	}
	return out, nil
}

// look is stages 1 and 2 (no change anywhere).
func (m *Module) look(ctx context.Context, fresh map[string]bool) (view, error) {
	var v view
	ls, err := m.listings(ctx, fresh)
	if err != nil {
		return v, err
	}
	rs, err := m.Machine.Roots(ctx)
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
	v.in = dd.Input{Now: m.Env.Clock.Now().Unix(), Listings: ls, Ignored: v.ignored, FirstSeen: seen, Missing: missing}
	for _, r := range rs.Roots {
		v.in.Roots = append(v.in.Roots, dd.Root{Name: r.Name, Path: r.Path, Managed: r.Mode == "managed"})
	}
	v.claims = map[string]svc.Record{}
	for _, r := range recs {
		v.in.Names = append(v.in.Names, r.Name())
		if d := r.Spec.Runtime.Docker; d != nil {
			v.claims[r.Name()] = r
			v.in.Claims = append(v.in.Claims, dd.Claim{Service: r.Name(), Runtime: string(svc.RuntimeDocker), Origin: string(r.Origin),
				Project: d.Project, Container: d.Container, ID: d.ID, Anchors: r.Monitor.Anchors, Auto: r.Auto, Pinned: r.Pinned})
		}
	}
	v.res = dd.Resolve(v.in)
	return v, nil
}

// Pass runs one pass of every source now.
func (m *Module) Pass(ctx context.Context) (api.DiscoveryRunResult, error) { return m.passOf(ctx, nil) }

// passOf runs one pass, the sources in fresh listing now (nil = all):
// resolve, then store the finals (stage 3).
func (m *Module) passOf(ctx context.Context, fresh map[string]bool) (api.DiscoveryRunResult, error) {
	m.pass.Lock()
	defer m.pass.Unlock()
	res := api.DiscoveryRunResult{Registered: []string{}, Refreshed: []string{}, Removed: []string{}, Errors: []string{}}
	v, err := m.look(ctx, fresh)
	if err != nil {
		return res, err
	}
	res.Mode, res.Ready = string(v.mode()), v.ready()
	for _, it := range v.res.Items {
		switch it.Outcome {
		case dd.OutcomePending:
			res.Pending++
		case dd.OutcomeSkipped:
			res.Skipped++
		}
	}
	f := v.res.Finals()
	if err := m.Store.Write(ctx, func(r Repo) error { return r.PutDiscoveryBookkeeping(f.FirstSeen, f.Missing) }); err != nil {
		return res, err
	}
	m.mu.Lock()
	m.lastRun = v.in.Now
	m.mu.Unlock()
	step := func(action, service, object string, rev int64) error {
		return module.Internal(ctx, m.Requests, module.InternalCaller(module.DiscoveryPrincipal), m.Env.IDs.New(), api.OpServiceDiscoverySync,
			api.ServiceDiscoverySyncParams{Action: action, Service: service, Object: object, Revision: rev})
	}
	fail := func(what string, err error) { res.Errors = append(res.Errors, what+": "+err.Error()) }
	for _, it := range f.Register {
		if err := step(api.SyncRegister, it.Service, it.Key(), 0); err != nil {
			fail(it.Key(), err)
			continue
		}
		res.Registered = append(res.Registered, it.Service)
	}
	for _, r := range f.Refresh {
		rec := v.claims[r.Service]
		if err := step(api.SyncRefresh, r.Service, claimKey(rec), rec.Revision); err != nil {
			fail(r.Service, err)
			continue
		}
		res.Refreshed = append(res.Refreshed, r.Service)
	}
	for _, g := range f.Collect {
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
	return runtimes.DockerKey(d.Container, d.Project)
}

func (m *Module) run(c module.TypedCall[api.Empty]) (any, error) { return m.Pass(c.Ctx) }

// pending answers the verdict of every object now, and the automatic
// registrations whose object is gone.
func (m *Module) pending(c module.TypedCall[api.Empty]) (any, error) {
	v, err := m.look(c.Ctx, nil)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	last := m.lastRun
	m.mu.Unlock()
	res := api.DiscoveryPendingResult{Mode: string(v.mode()), Ready: v.ready(), LastRun: last, Items: []api.DiscoveryPendingItem{}}
	for _, it := range v.res.Items {
		x := api.DiscoveryPendingItem{Key: it.Key(), Kind: it.Kind, Name: it.Name, Service: it.Service, Outcome: it.Outcome, Rule: it.Rule,
			Reason: it.Reason, Status: it.Status, Image: it.Image, Anchors: it.Anchors(), StableAt: it.StableAt, Source: it.Source, Roots: it.Roots}
		for _, mb := range it.Members {
			x.Members = append(x.Members, mb.Name)
		}
		res.Items = append(res.Items, x)
	}
	for _, g := range v.res.Gone {
		rec := v.claims[g.Service]
		x := api.DiscoveryPendingItem{Key: claimKey(rec), Kind: dd.KindContainer, Service: g.Service, Outcome: dd.OutcomeRegistered,
			Rule: dd.RuleClaimed, Status: "gone", Anchors: append([]string{}, rec.Monitor.Anchors...), MissingSince: g.Since, Roots: []string{}}
		if d := rec.Spec.Runtime.Docker; d.Project != "" {
			x.Kind, x.Name = dd.KindProject, d.Project
		} else {
			x.Name = d.Container
		}
		switch {
		case g.Collectable:
			x.Reason = "its object is gone: the registration is removed once the grace passes"
		default:
			x.Reason = "its object is gone: an admin decides (the service was taken over or discovery is off)"
		}
		res.Items = append(res.Items, x)
	}
	return res, nil
}

// ignore keeps discovery off an object or lets it back on.
func (m *Module) ignore(c module.TypedCall[api.DiscoveryIgnoreParams]) (any, error) {
	p := c.Params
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
