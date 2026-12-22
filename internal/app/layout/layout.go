// Package layout keeps the service roots of the machine (domain/layout):
// which directories hold services, by which pattern, managed or only
// watched, which one is the default. It is the port.RootCatalog every
// reader of the roots depends on (the monitor: what to scan; the plan
// executor: where a service directory goes; the observers: state.host),
// and lets an admin replace them (service.discovery.config.set). It is
// the bootstrap boundary of the roots: the only use-case module that
// names the fresh install's roots (layout.DefaultRoots). It writes its
// own table only: a managed root's directory is made by the first
// service created in it.
package layout

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	dl "github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{Module: "layout", Owns: []string{"LayoutRepo"}, Requires: []module.Name{"service.registry"}, Provides: []module.Name{"layout.roots"}}

// Services is what the module reads of the registrations: where each
// service lives.
type Services interface {
	All(ctx context.Context) ([]machine.Service, error)
}

// Module is the service roots use-case module.
type Module struct {
	Env   module.Env
	Store port.UnitOfWork[port.LayoutRepo]
	// Services keeps a managed root that still holds a service.
	Services Services
	// Changed, when set, is told after the roots changed (the monitor
	// watches and scans the new ones).
	Changed func(ctx context.Context)

	mu     sync.Mutex
	loaded bool
	cat    dl.Catalog
}

var _ port.RootCatalog = (*Module)(nil)

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	auth, none := access.OpMeta{Mode: access.ModeAuthorized}, module.NoResource
	return []module.OpDef{
		{Op: api.OpServiceDiscoveryConfigGet, Meta: auth, Effect: module.Read, Resource: none, Handler: m.get},
		{Op: api.OpServiceDiscoveryConfigSet, Meta: auth, Effect: module.Local, Resource: none, Handler: m.set},
	}
}

// Catalog is the effective service roots: the configured ones, or the
// fresh install's until an admin configures them.
func (m *Module) Catalog(ctx context.Context) (dl.Catalog, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loaded {
		return m.cat, nil
	}
	var roots []dl.ServiceRoot
	var ok bool
	err := m.Store.Read(ctx, func(tx port.LayoutRepo) error {
		var err error
		roots, ok, err = tx.ServiceRoots()
		return err
	})
	if err != nil {
		return dl.Catalog{}, err
	}
	if !ok {
		roots = dl.DefaultRoots(m.Env.Layout)
	}
	m.cat, m.loaded = dl.NewCatalog(roots), true
	return m.cat, nil
}

func (m *Module) get(c *module.Call) (any, error) {
	cat, err := m.Catalog(c.Ctx)
	if err != nil {
		return nil, err
	}
	return api.DiscoveryConfigResult{Roots: module.WireRoots(cat)}, nil
}

// set replaces the roots. Builtin is the module's to carry over (a root
// the fresh install made stays builtin), never the client's; changing a
// managed root's place or layout (mode, pattern, path) or removing it is
// refused while a registered service lives in it.
func (m *Module) set(c *module.Call) (any, error) {
	p := c.Params.(*api.DiscoveryConfigParams)
	cur, err := m.Catalog(c.Ctx)
	if err != nil {
		return nil, err
	}
	old := cur.Roots()
	roots := make([]dl.ServiceRoot, 0, len(p.Roots))
	for _, r := range p.Roots {
		n := m.Env.Layout.Normalize(dl.ServiceRoot{Name: r.Name, Path: r.Path, Pattern: r.Pattern,
			Mode: dl.ServiceRootMode(r.Mode), MonitorDefault: r.MonitorDefault, Ignore: r.Ignore, Default: r.Default})
		if o, ok := cur.Find(r.Name); ok {
			n.Builtin = o.Builtin
		}
		roots = append(roots, n)
	}
	if err := m.Env.Layout.CheckRoots(roots); err != nil {
		return nil, err
	}
	if err := dl.CheckChange(old, roots); err != nil {
		return nil, err
	}
	for _, o := range old {
		if o.Mode != dl.RootManaged {
			continue
		}
		n, ok := dl.NewCatalog(roots).Find(o.Name)
		if !ok || n.Mode != o.Mode || n.Pattern != o.Pattern || n.Path != o.Path {
			if err := m.inUse(c.Ctx, o.Name); err != nil {
				return nil, err
			}
		}
	}
	if err := m.Store.Write(c.Ctx, func(tx port.LayoutRepo) error { return tx.PutServiceRoots(roots) }); err != nil {
		return nil, err
	}
	next := dl.NewCatalog(roots)
	m.mu.Lock()
	m.cat, m.loaded = next, true
	m.mu.Unlock()
	if m.Changed != nil {
		m.Changed(c.Ctx)
	}
	return api.DiscoveryConfigResult{Roots: module.WireRoots(next)}, nil
}

// inUse refuses to remove a managed root, or change its mode, pattern
// or path, while a registered service lives in it.
func (m *Module) inUse(ctx context.Context, root string) error {
	if m.Services == nil {
		return nil
	}
	all, err := m.Services.All(ctx)
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(all, func(s machine.Service) bool { return s.Home == root }); i >= 0 {
		return fault.User(fault.Conflict, "err.detail.service.service_root_holds_service_delete_services", map[string]string{"root": fmt.Sprint(root), "service": fmt.Sprint(all[i].Name)}, "service root %s holds service %s: delete its services before removing it or changing its mode, pattern or path", root, all[i].Name)
	}
	return nil
}
