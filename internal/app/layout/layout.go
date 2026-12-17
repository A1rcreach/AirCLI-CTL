// Package layout keeps the service roots of the machine (domain/layout):
// which directories hold services, by which pattern, managed or only
// watched. It answers them to the monitor (what to scan) and to the plan
// executor (where a service directory goes), and lets an admin replace
// them (service.discovery.config.set). It writes its own table only: a
// managed root's directory is made by the first service created in it.
package layout

import (
	"context"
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
	roots  []dl.ServiceRoot
}

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	admin, none := access.AdminOnly, module.NoResource
	return []module.OpDef{
		{Op: api.OpServiceDiscoveryConfigGet, Class: admin, Effect: module.Read, Resource: none, Handler: m.get},
		{Op: api.OpServiceDiscoveryConfigSet, Class: admin, Effect: module.Local, Resource: none, Handler: m.set},
	}
}

// Roots are the effective service roots (the defaults until an admin
// configures them), normalized.
func (m *Module) Roots(ctx context.Context) ([]dl.ServiceRoot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loaded {
		return clone(m.roots), nil
	}
	var roots []dl.ServiceRoot
	var ok bool
	err := m.Store.Read(ctx, func(tx port.LayoutRepo) error {
		var err error
		roots, ok, err = tx.ServiceRoots()
		return err
	})
	if err != nil {
		return nil, err
	}
	if !ok {
		roots = m.Env.Layout.DefaultRoots()
	}
	m.roots, m.loaded = roots, true
	return clone(roots), nil
}

// Managed is the managed root a service directory goes in.
func (m *Module) Managed(ctx context.Context, home string) (dl.ServiceRoot, error) {
	roots, err := m.Roots(ctx)
	if err != nil {
		return dl.ServiceRoot{}, err
	}
	return dl.Managed(roots, home)
}

func (m *Module) get(c *module.Call) (any, error) {
	roots, err := m.Roots(c.Ctx)
	if err != nil {
		return nil, err
	}
	return api.DiscoveryConfigResult{Roots: Wire(roots)}, nil
}

func (m *Module) set(c *module.Call) (any, error) {
	p := c.Params.(*api.DiscoveryConfigParams)
	roots := make([]dl.ServiceRoot, 0, len(p.Roots))
	for _, r := range p.Roots {
		roots = append(roots, m.Env.Layout.Normalize(dl.ServiceRoot{Name: r.Name, Path: r.Path, Pattern: r.Pattern,
			Mode: dl.ServiceRootMode(r.Mode), MonitorDefault: r.MonitorDefault, Ignore: r.Ignore}))
	}
	if err := m.Env.Layout.CheckRoots(roots); err != nil {
		return nil, err
	}
	old, err := m.Roots(c.Ctx)
	if err != nil {
		return nil, err
	}
	for _, o := range old {
		if n, ok := dl.Find(roots, o.Name); ok && o.Mode == dl.RootManaged && (n.Mode != o.Mode || n.Pattern != o.Pattern) {
			if err := m.inUse(c.Ctx, o.Name); err != nil {
				return nil, err
			}
		} else if !ok && o.Mode == dl.RootManaged {
			if err := m.inUse(c.Ctx, o.Name); err != nil {
				return nil, err
			}
		}
	}
	if err := m.Store.Write(c.Ctx, func(tx port.LayoutRepo) error { return tx.PutServiceRoots(roots) }); err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.roots, m.loaded = clone(roots), true
	m.mu.Unlock()
	if m.Changed != nil {
		m.Changed(c.Ctx)
	}
	return api.DiscoveryConfigResult{Roots: Wire(roots)}, nil
}

// inUse refuses to remove a managed root, or change its mode or pattern,
// while a registered service lives in it.
func (m *Module) inUse(ctx context.Context, root string) error {
	if m.Services == nil {
		return nil
	}
	all, err := m.Services.All(ctx)
	if err != nil {
		return err
	}
	for _, s := range all {
		if s.Home == root {
			return fault.New(fault.Conflict, "service root %s holds service %s: delete its services before removing it or changing its mode or pattern", root, s.Name)
		}
	}
	return nil
}

// Wire is the roots as the wire carries them.
func Wire(roots []dl.ServiceRoot) []api.ServiceRoot {
	out := make([]api.ServiceRoot, 0, len(roots))
	for _, r := range roots {
		ig := r.Ignore
		if ig == nil {
			ig = []string{}
		}
		out = append(out, api.ServiceRoot{Name: r.Name, Path: r.Path, Pattern: r.Pattern, Mode: string(r.Mode),
			MonitorDefault: r.MonitorDefault, Ignore: ig, Builtin: r.Builtin})
	}
	return out
}

func clone(rs []dl.ServiceRoot) []dl.ServiceRoot {
	out := make([]dl.ServiceRoot, len(rs))
	for i, r := range rs {
		r.Ignore = append([]string(nil), r.Ignore...)
		out[i] = r
	}
	return out
}
