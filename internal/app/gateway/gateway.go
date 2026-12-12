// Package gateway is the gateway module's use cases: it stores the sites
// (host names, routes, upstreams), renders them through the gateway
// runtime (adapter/caddy is the one implementation), installs the
// configuration as a journal operation and reloads the gateway service
// through its service backend. The gateway holds no credential: the CTL
// service and the daemon authenticate.
package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	dgw "github.com/A1rcreach/AirCLI-CTL/internal/domain/gateway"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{
	Module:   "gateway",
	Owns:     []string{"GatewayRepo"},
	Requires: []module.Name{"service.catalog"},
	Emits:    []string{"gateway"},
}

// Repo is the module's view of a transaction.
type Repo interface {
	port.GatewayRepo
}

// Services finds the gateway service's record (service.catalog).
type Services interface {
	Record(ctx context.Context, name string) (svc.Record, error)
}

// Settings come from the daemon configuration's gateway section. The
// gateway is configured when Service is set.
type Settings struct {
	// Service is the registered airctl service that runs the gateway
	// program; apply reloads it through its backend.
	Service string
	// Console is where the console route reaches the CTL service.
	Console dgw.Console
}

// Module is the gateway use-case module.
type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Journal  journal.Scope[Repo]
	Runtime  port.GatewayRuntime
	Backends port.Backends
	Services Services
	Settings Settings
}

// Ops is the module's operation table. Deleting a site and applying can
// take the console itself away: both are hold-confirmed.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpGatewaySiteList, Class: access.PublicRead, Effect: module.Read, Resource: module.SystemResource, Handler: m.list},
		{Op: api.OpGatewaySiteSet, Class: access.AdminOnly, Effect: module.Journaled, Confirm: module.ConfirmClick, Resource: module.SystemResource, Handler: m.set},
		{Op: api.OpGatewaySiteDelete, Class: access.AdminOnly, Effect: module.Journaled, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.del},
		{Op: api.OpGatewayApply, Class: access.AdminOnly, Effect: module.Journaled, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.apply},
	}
}

func toAPI(s dgw.Site) api.GatewaySite {
	out := api.GatewaySite{Name: s.Name, Hosts: s.Hosts, Cert: s.Cert, Routes: []api.GatewayRoute{}}
	for _, r := range s.Routes {
		out.Routes = append(out.Routes, api.GatewayRoute{Path: r.Path, Upstream: r.Upstream})
	}
	return out
}

func fromAPI(s api.GatewaySite) dgw.Site {
	out := dgw.Site{Name: s.Name, Hosts: append([]string(nil), s.Hosts...), Cert: s.Cert}
	for _, r := range s.Routes {
		out.Routes = append(out.Routes, dgw.Route{Path: r.Path, Upstream: r.Upstream})
	}
	return out
}

func (m *Module) sites(ctx context.Context) ([]dgw.Site, error) {
	var sites []dgw.Site
	err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		sites, err = r.ListSites()
		return err
	})
	return sites, err
}

func (m *Module) list(c *module.Call) (any, error) {
	sites, err := m.sites(c.Ctx)
	if err != nil {
		return nil, err
	}
	res := api.GatewaySiteListResult{Sites: []api.GatewaySite{}}
	for _, s := range sites {
		res.Sites = append(res.Sites, toAPI(s))
	}
	return res, nil
}

func (m *Module) set(c *module.Call) (any, error) {
	p := c.Params.(*api.GatewaySiteSetParams)
	site := fromAPI(p.Site)
	if err := site.Validate(); err != nil {
		return nil, err
	}
	sites, err := m.sites(c.Ctx)
	if err != nil {
		return nil, err
	}
	next := []dgw.Site{site}
	for _, s := range sites {
		if s.Name != site.Name {
			next = append(next, s)
		}
	}
	if err := dgw.ValidateSites(next); err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpGatewaySiteSet), site.Name, c.Subject.UID, toAPI(site), nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	if err := m.Journal.Commit(c.Ctx, op, func(r Repo) error { return r.PutSite(site, m.Env.Now().Unix()) }); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	m.publish(c.Ctx, "gateway.site.set", site.Name)
	return api.OpResult{OpID: op.ID(), Message: "site " + site.Name + " stored (run gateway apply to make it effective)"}, nil
}

func (m *Module) del(c *module.Call) (any, error) {
	p := c.Params.(*api.NameParams)
	op, err := m.Journal.Begin(c.Ctx, string(api.OpGatewaySiteDelete), p.Name, c.Subject.UID, p, func(r Repo) error {
		_, err := r.GetSite(p.Name)
		return err
	})
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	if err := m.Journal.Commit(c.Ctx, op, func(r Repo) error { return r.DeleteSite(p.Name) }); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	m.publish(c.Ctx, "gateway.site.delete", p.Name)
	return api.OpResult{OpID: op.ID(), Message: "site " + p.Name + " deleted (run gateway apply to make it effective)"}, nil
}

// apply renders every stored site, validates the result with the gateway
// program, installs it (restored from the journal backup on failure or
// crash) and reloads the gateway service without a restart.
func (m *Module) apply(c *module.Call) (any, error) {
	if m.Runtime == nil || m.Settings.Service == "" {
		return nil, fault.New(fault.Unsupported, "the gateway is not configured (gateway section of the daemon configuration)")
	}
	sites, err := m.sites(c.Ctx)
	if err != nil {
		return nil, err
	}
	conf, err := m.Runtime.Render(dgw.Config{Sites: sites, Console: m.Settings.Console})
	if err != nil {
		return nil, err
	}
	rec, err := m.Services.Record(c.Ctx, m.Settings.Service)
	if err != nil {
		return nil, fault.New(fault.NotFound, "gateway service %s is not registered: %v", m.Settings.Service, err)
	}
	b, err := m.Backends.For(rec.Spec.Backend)
	if err != nil {
		return nil, err
	}
	if !b.Caps().Reload {
		return nil, fault.New(fault.Unsupported, "the %s backend of %s cannot reload", rec.Spec.Backend, rec.Spec.Name)
	}
	if err := m.Runtime.Validate(c.Ctx, conf); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(conf)
	digest := hex.EncodeToString(sum[:])
	op, err := m.Journal.Begin(c.Ctx, string(api.OpGatewayApply), rec.Spec.Name, c.Subject.UID,
		map[string]any{"sites": len(sites), "sha256": digest}, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	fail := func(err error) (any, error) { return nil, op.Abort(c.Ctx, err) }
	restore, err := op.BackupFile(m.Runtime.ConfigPath())
	if err != nil {
		return fail(err)
	}
	if err := op.Undo(c.Ctx, restore); err != nil {
		return fail(err)
	}
	if err := op.Prepared(c.Ctx); err != nil {
		return fail(err)
	}
	if err := m.Runtime.Install(conf); err != nil {
		return fail(err)
	}
	if _, err := b.Reload(c.Ctx, rec.UnitName()); err != nil {
		return fail(fault.New(fault.Unit, "reload %s: %v (configuration restored)", rec.UnitName(), err))
	}
	if err := op.Applied(c.Ctx); err != nil {
		return fail(err)
	}
	if err := op.Commit(c.Ctx); err != nil {
		return fail(err)
	}
	m.publish(c.Ctx, "gateway.applied", rec.Spec.Name)
	return api.OpResult{OpID: op.ID(), Message: fmt.Sprintf("%d site(s) applied, %s reloaded (sha256 %s)", len(sites), rec.UnitName(), digest[:12])}, nil
}

func (m *Module) publish(ctx context.Context, kind, subject string) {
	if m.Env.Events != nil {
		m.Env.Events.Publish(ctx, event.Kind(kind), subject, "")
	}
}
