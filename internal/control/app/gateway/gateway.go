// Package gateway is the CTL service's gateway module: it stores the
// sites (host names, routes, upstreams) in ctl.db and makes them what the
// gateway runs. The gateway program is driven through port.Gateway
// (control/adapter/caddy is the one implementation): the CTL service
// renders and loads its configuration over the program's management
// socket. The daemon knows no gateway program: it only places
// certificate files (system.cert.place / system.cert.prune) and runs the
// unit. gateway apply places the certificates the sites name, loads,
// health-checks, and rolls back to what last passed (gateway_applied,
// gateway_placed in ctl.db) with an event and a notification on failure;
// the placement loop (Run) does the same after the gateway unit started
// a new process. gateway.install is one plan (host.group.ensure and
// host.group.member for the group that reaches the management socket,
// gateway.register, gateway.base with the startup configuration rendered
// here, gateway.dropin). A restart is the plan gateway.restart, receipt
// first.
package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dcert "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/cert"
	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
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

// Machine is the daemon: the gateway's unit, group and placement root
// (state.host), the unit's state (state.units) and the placement link
// requests.
type Machine interface {
	Host(ctx context.Context) (api.StateHostResult, error)
	UnitState(ctx context.Context, p api.StateUnitsParams) (api.StateUnitsResult, error)
	CertPlace(ctx context.Context, p api.CertPlaceParams) (api.CertPlaceResult, error)
	CertPrune(ctx context.Context, keep []string) (api.CertPruneResult, error)
}

// Notifier notifies the administrators (control/app/notify).
type Notifier interface {
	Notify(ctx context.Context, d dn.Draft, eventKey string) error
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
	Notifier Notifier
	Gateway  port.Gateway
	// Console is where the console route reaches the CTL service (its own
	// listener, from its configuration).
	Console dgw.Console
	// ServiceUser is the CTL service's own account: install makes it a
	// member of the gateway's group, which reaches the management socket.
	ServiceUser string
	Log         *slog.Logger
	// Debounce is the placement loop's quiet wait (0: Debounce).
	Debounce time.Duration

	mu        sync.Mutex // one convergence at a time
	lm        sync.Mutex // the loop's state and the unit's name
	unitName  string
	placedPID uint32
	failing   bool
	backoff   time.Duration
	once      sync.Once
	kickc     chan bool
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

func (m *Module) publish(ctx context.Context, kind, subject string, data ...string) {
	if m.Events != nil {
		m.Events.Publish(ctx, kind, subject, strings.Join(data, ""))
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
		return m.Events.Append(r, api.EventGatewaySiteDeleted, name, "")
	}); err != nil {
		return nil, err
	}
	m.Events.Published(api.EventGatewaySiteDeleted)
	return api.OpResult{Message: "site " + name + " deleted (run gateway apply to make it effective)"}, nil
}

// apply makes the stored sites what the gateway runs (converge): placed,
// loaded, health-checked, or rolled back to what last passed.
func (m *Module) apply(c *module.Call) (any, error) {
	st, err := m.state(c.Ctx)
	if err != nil {
		return nil, err
	}
	if st.ActiveState != "active" {
		return nil, fault.New(fault.NotInstalled, "the gateway %s is not running (%s): gateway install starts it", st.Unit, st.ActiveState)
	}
	sites, err := m.sites(c.Ctx)
	if err != nil {
		return nil, err
	}
	ctx := port.Detached(c.Ctx)
	if err := m.converge(ctx, sites); err != nil {
		return nil, err
	}
	m.publish(ctx, api.EventGatewayApplied, "gateway")
	return api.OpResult{Message: fmt.Sprintf("%d site(s) placed, loaded and health-checked", len(sites))}, nil
}

// unit is the gateway's unit the daemon is configured with.
func (m *Module) unit(ctx context.Context) (string, error) {
	m.lm.Lock()
	u := m.unitName
	m.lm.Unlock()
	if u != "" {
		return u, nil
	}
	h, err := m.Machine.Host(ctx)
	if err != nil {
		return "", err
	}
	if h.Units["gateway"] == "" {
		return "", fault.New(fault.Unsupported, "the gateway is not configured (gateway section of the daemon configuration)")
	}
	m.lm.Lock()
	m.unitName = h.Units["gateway"]
	m.lm.Unlock()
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
	res := api.GatewayStatusResult{Unit: unit, Sites: len(sites), Certs: []api.GatewayPlacedCert{}}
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
	if len(st.Units) == 1 {
		f := st.Units[0]
		res.LoadState, res.ActiveState, res.SubState, res.MainPID = f.LoadState, f.ActiveState, f.SubState, f.MainPID
	}
	return res, nil
}

// target is the target of every gateway step: the daemon decides what it
// is from its configuration.
const target = "gateway"

// install sends gateway.install as one plan: the gateway's group (the
// daemon's gateway.group) with the CTL service's account as a member,
// the unit, the startup configuration rendered here and the hardening
// drop-in; the daemon starts the gateway. The CTL service reaches the
// management socket with the group after its own next start (a running
// process keeps the groups it started with).
func (m *Module) install(c *module.Call) (any, error) {
	h, err := m.Machine.Host(c.Ctx)
	if err != nil {
		return nil, err
	}
	if h.GatewayGroup == "" {
		return nil, fault.New(fault.Unsupported, "the gateway is not configured (gateway section of the daemon configuration)")
	}
	if m.ServiceUser == "" {
		return nil, fault.New(fault.Internal, "gateway install: the CTL service's account is unknown")
	}
	member, err := json.Marshal(api.HostMember{User: m.ServiceUser, Present: true})
	if err != nil {
		return nil, err
	}
	base, err := json.Marshal(api.GatewayBase{Config: string(m.Gateway.Startup())})
	if err != nil {
		return nil, err
	}
	dropin, err := json.Marshal(api.UnitDropin{Content: unit.GatewayDropIn(h.GatewayGroup)})
	if err != nil {
		return nil, err
	}
	st, err := m.Planner.Apply(c, "gateway", 0,
		api.Step{Intent: api.IntentHostGroupEnsure, Target: h.GatewayGroup},
		api.Step{Intent: api.IntentHostGroupMember, Target: h.GatewayGroup, Payload: member},
		api.Step{Intent: api.IntentGatewayRegister, Target: target},
		api.Step{Intent: api.IntentGatewayBase, Target: target, Payload: base},
		api.Step{Intent: api.IntentGatewayDropin, Target: target, Payload: dropin})
	if err != nil {
		return nil, err
	}
	return api.OpResult{OpID: st.OpID, Message: "gateway installed and started with its startup configuration; " +
		m.ServiceUser + " joined group " + h.GatewayGroup + " and reaches the management socket after the CTL service restarts (then run gateway apply)"}, nil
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
