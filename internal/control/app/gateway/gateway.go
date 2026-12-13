// Package gateway is the CTL service's gateway module: it stores the
// sites (host names, routes, upstreams) in ctl.db, renders them with the
// console route (port.GatewayRenderer; Caddy is the one adapter) and
// sends the result to the daemon as a plan (proxy.apply), which validates,
// installs and loads it or rolls the previous configuration back.
// gateway.install is one plan too (gateway.register, gateway.base,
// gateway.dropin): the daemon takes the unit, program, files and account
// from its own configuration, the CTL contributes the hardening drop-in
// only. A restart is the plan gateway.restart, receipt first: the daemon
// commits it as the receipt and restarts over D-Bus after the reply. The
// gateway holds no credential: the CTL service and the daemon
// authenticate.
package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dcert "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/cert"
	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/unit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Repo is the module's view of a transaction.
type Repo interface {
	port.GatewayRepo
	port.EventRepo
	// GetCert finds the certificate a site names (control/app/cert).
	GetCert(name string) (dcert.Cert, error)
}

// Machine reads what the daemon reports: the gateway's unit (state.host)
// and its state (state.units).
type Machine interface {
	Host(ctx context.Context) (api.StateHostResult, error)
	UnitState(ctx context.Context, p api.StateUnitsParams) (api.StateUnitsResult, error)
}

// Plans sends the request's plan (control/app/machine.Planner).
type Plans interface {
	Apply(c *module.Call, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error)
}

// Events publishes business events (control/app/events).
type Events interface {
	Publish(ctx context.Context, kind, subject, data string)
	// Append and Published record an event in a local request's one
	// write transaction and announce it after the commit.
	Append(r port.EventRepo, kind, subject, data string) error
	Published(kind string)
}

// Module is the gateway module of the control plane.
type Module struct {
	Env      module.Env
	Store    port.UnitOfWork[Repo]
	Planner  Plans
	Machine  Machine
	Events   Events
	Renderer port.GatewayRenderer
	// Console is where the console route reaches the CTL service (its own
	// listener, from its configuration).
	Console dgw.Console
}

// Name is the module name.
func (m *Module) Name() string { return "gateway" }

// Ops is the module's operation table. Deleting a site, applying and
// restarting can take the console itself away: they are hold-confirmed.
func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpGatewaySiteList, Class: policy.PublicRead, Effect: module.Read, Resource: module.SystemResource, Handler: m.list},
		{Op: api.OpGatewaySiteSet, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmClick, Resource: module.SystemResource, Handler: m.set},
		{Op: api.OpGatewaySiteDelete, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.del},
		{Op: api.OpGatewayApply, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.apply},
		{Op: api.OpGatewayStatus, Class: policy.PublicRead, Effect: module.Read, Resource: module.SystemResource, Handler: m.status},
		{Op: api.OpGatewayRestart, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.restart},
		{Op: api.OpGatewayUninstall, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.uninstall},
		{Op: api.OpGatewayInstall, Class: policy.AdminOnly, Effect: module.Write, Confirm: module.ConfirmHold, Resource: module.SystemResource, Handler: m.install},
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

func (m *Module) publish(ctx context.Context, kind, subject string) {
	if m.Events != nil {
		m.Events.Publish(ctx, kind, subject, "")
	}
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

// set stores a site (a ctl.db record only; apply makes it effective).
func (m *Module) set(c *module.Call) (any, error) {
	site := fromAPI(c.Params.(*api.GatewaySiteSetParams).Site)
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
		return m.Events.Append(r, api.EventGatewaySiteSet, site.Name, "")
	})
	if err != nil {
		return nil, err
	}
	m.Events.Published(api.EventGatewaySiteSet)
	return api.OpResult{Message: "site " + site.Name + " stored (run gateway apply to make it effective)"}, nil
}

func (m *Module) del(c *module.Call) (any, error) {
	name := c.Params.(*api.NameParams).Name
	if err := m.Store.Write(c.Ctx, func(r Repo) error {
		if err := r.DeleteSite(name); err != nil {
			return err
		}
		return m.Events.Append(r, api.EventGatewaySiteDelete, name, "")
	}); err != nil {
		return nil, err
	}
	m.Events.Published(api.EventGatewaySiteDelete)
	return api.OpResult{Message: "site " + name + " deleted (run gateway apply to make it effective)"}, nil
}

// apply renders every stored site and sends the result as proxy.apply:
// the daemon validates it with the gateway program, installs it and loads
// it in place, or restores and reloads the previous configuration.
func (m *Module) apply(c *module.Call) (any, error) {
	sites, err := m.sites(c.Ctx)
	if err != nil {
		return nil, err
	}
	conf, err := m.Renderer.Render(dgw.Config{Sites: sites, Console: m.Console})
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(api.ProxyApply{Content: string(conf)})
	if err != nil {
		return nil, err
	}
	st, err := m.Planner.Apply(c, "gateway", 0, api.Step{Intent: api.IntentProxyApply, Target: target, Payload: payload})
	if err != nil {
		return nil, err
	}
	m.publish(c.Ctx, api.EventGatewayApplied, "gateway")
	return api.OpResult{OpID: st.OpID, Message: fmt.Sprintf("%d site(s) applied and loaded", len(sites))}, nil
}

// unit is the gateway's unit the daemon is configured with.
func (m *Module) unit(ctx context.Context) (string, error) {
	h, err := m.Machine.Host(ctx)
	if err != nil {
		return "", err
	}
	if h.Units["gateway"] == "" {
		return "", fault.New(fault.Unsupported, "the gateway is not configured (gateway section of the daemon configuration)")
	}
	return h.Units["gateway"], nil
}

// status is the gateway's unit state and the stored sites count.
func (m *Module) status(c *module.Call) (any, error) {
	unit, err := m.unit(c.Ctx)
	if err != nil {
		return nil, err
	}
	st, err := m.Machine.UnitState(c.Ctx, api.StateUnitsParams{Units: []string{unit}})
	if err != nil {
		return nil, err
	}
	sites, err := m.sites(c.Ctx)
	if err != nil {
		return nil, err
	}
	res := api.GatewayStatusResult{Unit: unit, Sites: len(sites)}
	if len(st.Units) == 1 {
		f := st.Units[0]
		res.LoadState, res.ActiveState, res.SubState, res.MainPID = f.LoadState, f.ActiveState, f.SubState, f.MainPID
	}
	return res, nil
}

// target is the target of every gateway step: the daemon decides what it
// is from its configuration.
const target = "gateway"

// install sends gateway.install as one plan.
func (m *Module) install(c *module.Call) (any, error) {
	payload, err := json.Marshal(api.UnitDropin{Content: unit.GatewayDropIn()})
	if err != nil {
		return nil, err
	}
	st, err := m.Planner.Apply(c, "gateway", 0, api.Step{Intent: api.IntentGatewayRegister, Target: target},
		api.Step{Intent: api.IntentGatewayBase, Target: target}, api.Step{Intent: api.IntentGatewayDropin, Target: target, Payload: payload})
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: st.OpID, Message: "gateway installed (run gateway apply to start it with the stored sites)"}, nil
}

// restart sends gateway.restart: the daemon commits it as the receipt and
// restarts the gateway after its reply, since the console route itself
// goes through the gateway.
func (m *Module) restart(c *module.Call) (any, error) {
	unit, err := m.unit(c.Ctx)
	if err != nil {
		return nil, err
	}
	st, err := m.Planner.Apply(c, "gateway", 0, api.Step{Intent: api.IntentGatewayRestart, Target: target})
	if err != nil {
		return nil, err
	}
	return api.Receipt{OpID: st.OpID, Unit: unit, Message: "receipt recorded; " + unit + " restarts after this reply"}, nil
}

// uninstall is receipt-first, like restart (the console route itself
// goes through the gateway): the plan of gateway.uninstall commits as
// the receipt, the daemon uninstalls after the reply in one plan rolled
// back whole on failure, and the outcome is the event gateway.uninstalled
// or gateway.uninstall_failed. It fails closed while sites are defined
// (AIR-CONFLICT: delete them, so nothing still expects to be served); the
// certificates stay, a separate cert delete removes them.
func (m *Module) uninstall(c *module.Call) (any, error) {
	sites, err := m.sites(c.Ctx)
	if err != nil {
		return nil, err
	}
	if len(sites) > 0 {
		names := make([]string, len(sites))
		for i, s := range sites {
			names[i] = s.Name
		}
		return nil, fault.New(fault.Conflict, "the gateway still has sites (%s): delete them first (gateway site delete)", strings.Join(names, ", "))
	}
	unit, err := m.unit(c.Ctx)
	if err != nil {
		return nil, err
	}
	st, err := m.Planner.Apply(c, "gateway", 0, api.Step{Intent: api.IntentGatewayUninstall, Target: target})
	if err != nil {
		return nil, err
	}
	return api.Receipt{OpID: st.OpID, Unit: unit, Message: "receipt recorded; " + unit + " is uninstalled after this reply (certificates kept; outcome: event gateway.uninstalled or gateway.uninstall_failed)"}, nil
}
