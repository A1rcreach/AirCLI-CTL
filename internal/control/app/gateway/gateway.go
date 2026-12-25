// Package gateway is the control service's gateway module: it stores the
// sites (host names, routes, upstreams) in ctl.db and makes them what the
// gateway runs. The gateway program is the control service's child: the
// supervisor (control/adapter/procsup) runs it confined and reports every
// generation of its process to this module (Started, Exited, Failed); it
// is driven through port.Gateway (control/adapter/caddy is the one
// implementation) on the generation's management socket. The host agent
// knows no gateway program: it only places certificate files
// (system.cert.place /.airctl.cert.prune). gateway apply places the
// certificates the sites name, loads, health-checks, and rolls back to
// what last passed (gateway_applied, gateway_placed in ctl.db) with an
// event and a notification on failure; the placement loop (Run) does the
// same for every new generation, which starts from its startup
// configuration only.
package gateway

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dcert "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/cert"
	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Repo is the module's view of a transaction.
type Repo interface {
	port.GatewayRepo
	port.ConfigVersionRepo
	port.EventRepo
	// GetCert finds the certificate a site names (control/app/cert).
	GetCert(name string) (dcert.Cert, error)
}

// Machine is the host agent: the gateway's unit, group and placement root
// (state.host), the unit's state (state.units) and the placement link
// requests.
type Machine interface {
	Host(ctx context.Context) (api.StateHostResult, error)
	UnitState(ctx context.Context, p api.StateUnitsParams) (api.StateUnitsResult, error)
	CertPlace(ctx context.Context, p api.CertPlaceParams) (api.CertPlaceResult, error)
	CertPrune(ctx context.Context, keep []string) (api.CertPruneResult, error)
}

// Notifier notifies the administrators (control/app/notify).
type Notifier = module.Notifier

// Events publishes business events (control/app/events).
type Events = module.TransactionalEvents

// Module is the gateway module of the control plane.
type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Machine  Machine
	Events   Events
	Notifier Notifier
	Gateway  port.Gateway
	// Process is the gateway program's process (nil: no gateway is
	// configured: gateway.program of the CTL configuration).
	Process port.GatewayProcess
	// Console is where the console route reaches the control service (its own
	// listener, from its configuration).
	Console dgw.Console
	Log     *slog.Logger
	// Debounce is the placement loop's quiet wait (0: Debounce).
	Debounce time.Duration

	mu        sync.Mutex // one convergence at a time
	lm        sync.Mutex // the loop's state
	placedGen uint64
	failing   bool
	backoff   time.Duration
	once      sync.Once
	kickc     chan bool
}

// Name is the module name.
func (m *Module) Name() string { return "gateway" }

// Ops is the module's operation table. Deleting a site and applying can
// take the console itself away: they are critical-confirmed.
func (m *Module) Ops() []module.OpDef {
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	return []module.OpDef{
		module.Typed(module.OpDef{Op: api.OpGatewaySiteList, Meta: auth, Effect: module.Read, Resource: module.Kind(module.Site), ListFilter: siteItems()}, m.list),
		module.Typed(module.OpDef{Op: api.OpGatewaySiteSet, Meta: auth, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: module.Named(module.Site, func(p *api.GatewaySiteSetParams) string { return p.Site.Name })}, m.set),
		module.Typed(module.OpDef{Op: api.OpGatewaySiteDelete, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: module.Named(module.Site, func(p *api.NameParams) string { return p.Name })}, m.del),
		module.Typed(module.OpDef{Op: api.OpGatewayApply, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: module.Kind(module.Site)}, m.apply),
		module.Typed(module.OpDef{Op: api.OpGatewayStatus, Meta: auth, Effect: module.Read, Resource: module.Kind(module.Site)}, m.status),
		module.Typed(module.OpDef{Op: api.OpGatewayHistory, Meta: auth, Effect: module.Read, Resource: module.Kind(module.Site)}, m.history),
		module.Typed(module.OpDef{Op: api.OpGatewayShow, Meta: auth, Effect: module.Read, Resource: module.Kind(module.Site)}, m.show),
		module.Typed(module.OpDef{Op: api.OpGatewayPreview, Meta: auth, Effect: module.Read, Resource: module.Kind(module.Site)}, m.preview),
		module.Typed(module.OpDef{Op: api.OpGatewayRollback, Meta: auth, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: module.Kind(module.Site)}, m.rollbackOp),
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

func (m *Module) publish(ctx context.Context, kind, subject string, data ...string) {
	if m.Events != nil {
		m.Events.Publish(ctx, kind, subject, strings.Join(data, ""))
	}
}

func (m *Module) list(c module.TypedCall[api.Empty]) (any, error) {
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

// set stores a site (a ctl.db record only; apply makes it effective).
func (m *Module) set(c module.TypedCall[api.GatewaySiteSetParams]) (any, error) {
	site := fromAPI(c.Params.Site)
	if err := site.Validate(); err != nil {
		return nil, err
	}
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		sites, err := r.ListSites()
		if err != nil {
			return err
		}
		next := []dgw.Site{site}
		for _, s := range sites {
			if s.Name != site.Name {
				next = append(next, s)
			}
		}
		if err := dgw.ValidateSites(next); err != nil {
			return err
		}
		if site.Cert != "" {
			if _, err := r.GetCert(site.Cert); err != nil {
				return err
			}
		}
		if err := r.PutSite(site, m.Env.Now().Unix()); err != nil {
			return err
		}
		return m.Events.Append(r, api.EventGatewaySiteUpdated, site.Name, "")
	})
	if err != nil {
		return nil, err
	}
	m.Events.Published(api.EventGatewaySiteUpdated)
	return api.OpResult{Text: api.Result("result.gateway.site_stored", "name", site.Name)}, nil
}

func (m *Module) del(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		if err := r.DeleteSite(name); err != nil {
			return err
		}
		return m.Events.Append(r, api.EventGatewaySiteDeleted, name, "")
	}); err != nil {
		return nil, err
	}
	m.Events.Published(api.EventGatewaySiteDeleted)
	return api.OpResult{Text: api.Result("result.gateway.site_deleted", "name", name)}, nil
}

// apply makes the stored sites what the gateway's running generation
// runs (converge): placed, loaded, health-checked, or rolled back to what
// last passed.
func (m *Module) apply(c module.TypedCall[api.GatewayApplyParams]) (any, error) {
	p := c.Params
	if p.ExpectRevision != nil && *p.ExpectRevision < 0 {
		return nil, fault.User(fault.Invalid, "err.detail.gateway.invalid_revision", nil, "expect_revision must be non-negative")
	}
	if err := validate.Text(p.Note, "note", 300); p.Note != "" && err != nil {
		return nil, err
	}
	g, err := m.current(c.Ctx)
	if err != nil {
		return nil, err
	}
	sites, err := m.sites(c.Ctx)
	if err != nil {
		return nil, err
	}
	ctx := port.Detached(c.Ctx)
	if err := m.convergeWithVersion(ctx, g, sites, convergeOpts{
		expectRev: p.ExpectRevision,
		expectSHA: p.ExpectSHA256,
		source:    api.ConfigSourceApply,
		author:    c.Caller.User,
		note:      p.Note,
	}); err != nil {
		return nil, err
	}
	m.publish(ctx, api.EventGatewayApplied, "gateway")
	return api.OpResult{Text: api.Result("result.gateway.applied", "n", fmt.Sprint(len(sites)))}, nil
}

// StartWait bounds how long an apply waits for a gateway process that is
// starting (the control service just started it, or restarts it) to become
// ready, polling every startPoll; a process in backoff or stopped is
// refused at once.
const (
	StartWait = 20 * time.Second
	startPoll = 100 * time.Millisecond
)

// current is the generation of the gateway's process that is ready,
// once a starting one is (StartWait).
func (m *Module) current(ctx context.Context) (port.GatewayGeneration, error) {
	if m.Process == nil {
		return port.GatewayGeneration{}, fault.User(fault.Unsupported, "err.detail.gateway.no_gateway_is_configured_gateway_program", nil, "no gateway is configured (gateway.program of the control service's configuration)")
	}
	g, ok := m.Process.Current()
	for deadline := m.Env.Now().Add(StartWait); !ok && m.Process.Status().Phase == "starting" && m.Env.Now().Before(deadline); {
		t := time.NewTimer(startPoll)
		select {
		case <-ctx.Done():
			t.Stop()
			return port.GatewayGeneration{}, ctx.Err()
		case <-t.C:
		}
		g, ok = m.Process.Current()
	}
	if !ok {
		st := m.Process.Status()
		why := st.Phase
		if st.LastExit != "" {
			why += "; last: " + st.LastExit
		}
		return port.GatewayGeneration{}, fault.User(fault.ServiceFailed, "err.detail.gateway.gateway_s_process_running_restarted_automaticall", map[string]string{"name": fmt.Sprint(why)}, "the gateway's process is not running (%s): it is restarted automatically", why)
	}
	return g, nil
}

// status is the gateway's process, the stored sites count and the placed
// certificates.
func (m *Module) status(c module.TypedCall[api.Empty]) (any, error) {
	if m.Process == nil {
		return nil, fault.User(fault.Unsupported, "err.detail.gateway.no_gateway_is_configured_gateway_program", nil, "no gateway is configured (gateway.program of the control service's configuration)")
	}
	sites, err := m.sites(c.Ctx)
	if err != nil {
		return nil, err
	}
	st := m.Process.Status()
	res := api.GatewayStatusResult{Phase: st.Phase, Generation: st.Generation, PID: st.PID, StartedAt: st.StartedAt, Restarts: st.Restarts,
		RetryAt: st.RetryAt, LastExit: st.LastExit, Sandbox: st.Sandbox, Sites: len(sites), Certs: []api.GatewayPlacedCert{}}
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		placed, err := r.ListPlaced()
		for _, p := range placed {
			res.Certs = append(res.Certs, api.GatewayPlacedCert{Name: p.Name, Target: p.Current.Target, Fingerprint: p.Current.LeafFingerprint,
				PreviousTarget: p.Previous.Target, PreviousFingerprint: p.Previous.LeafFingerprint})
		}
		return err
	}); err != nil {
		return nil, err
	}
	return res, nil
}

func siteItems() *module.ListFilter {
	return module.FieldItems(
		api.OpGatewaySiteList,
		module.Site,
		func(r api.GatewaySiteListResult) []api.GatewaySite { return r.Sites },
		func(r api.GatewaySiteListResult, kept []api.GatewaySite) api.GatewaySiteListResult {
			r.Sites = kept
			return r
		},
		func(s api.GatewaySite) string { return s.Name },
	)
}
