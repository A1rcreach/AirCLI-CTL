package wiring

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/cert"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/sso"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/telemetry"
	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	dnotify "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/air-kit/go/authz/schema"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/contract"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/discovery"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/events"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/feed"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/jit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/plugin"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/secret"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/sshd"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/sshkey"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Daemon is everything the control plane asks the host agent over the link.
type Daemon interface {
	dispatch.Daemon
	setting.Daemon
	feed.Source
	machine.Link
	sshd.State
	runtimes.Machine
	runtimes.Extensions
	reconcile.Machine
	service.Machine
	discovery.Machine
	account.Machine
	sshkey.Machine
	gateway.Machine
	cert.Machine
}

// Deps are the adapters and settings the control plane runs on.
type Deps struct {
	Store     port.Store
	Clock     clock.Clock
	IDs       ids.IDs
	Passwords port.Passwords
	// LoginDecoy is a password hash made at the start (identity.Module.Decoy).
	LoginDecoy string
	// Sealer seals the OIDC signing keys (the master key).
	Sealer port.Sealer
	KeyGen port.SigningKeys
	// ACME orders site certificates from ACMEDirectory (nil or "": the
	// control service's configuration has no acme section).
	ACME          port.ACME
	ACMEDirectory string
	ACMEContact   []string
	Hosts         port.Directory
	Daemon        Daemon
	Channels      []port.NotifyChannel
	Log           *slog.Logger
	// ServiceUID is the control service's own uid (never bound to an account).
	ServiceUID uint32
	Sessions   identity.Sessions
	OIDCIssuer string
	// CTL is the control service's configured part of the System section;
	// its ReadOnly refuses every write over the web.
	CTL api.ControlSettings
	// Console is where the gateway's console route reaches the control
	// service (its own HTTP listener).
	Console dgw.Console
	// Gateway drives the gateway program (control/adapter/caddy).
	Gateway port.Gateway
	// GatewayProcess is the gateway program's process, the supervisor's
	// (nil: no gateway configured).
	GatewayProcess port.GatewayProcess
	// RunSentinel runs the local Sentinel telemetry agent loop.
	RunSentinel func(ctx context.Context, interval time.Duration, emit func(raw []byte) error) error
	// SampleTop performs an on-demand, non-persisted Top N process snapshot on this host.
	SampleTop func(ctx context.Context, limit int) (api.NodeTelemetryTopResult, error)
}

// App is the assembled control plane.
type App struct {
	Dispatcher *dispatch.Dispatcher
	Identity   *identity.Module
	// Policy checks the managed template of user at startup.
	Policy    *policy.Module
	Notify    *notify.Module
	Feed      *feed.Reader
	Reconcile *reconcile.Module
	// Gateway runs the gateway placement loop (Run).
	Gateway *gateway.Module
	// Audit is the control plane's audit chain.
	Audit *audit.Log
	// Planner sends the business operations' plans.
	Planner *machine.Planner
	// Challenges are the ACME HTTP-01 answers the HTTP server serves.
	Challenges *cert.Challenges
	// Cert scans the site certificates hourly (Run): expiry notices and
	// automatic ACME renewal.
	Cert *cert.Module
	// Redeliveries is the re-delivery loop of rotated secrets (Run).
	Redeliveries *service.Module
	// Discovery is the Docker discovery loop (Run).
	Discovery *discovery.Module
	// Monitor owns findings ingest and the time series: collection
	// orchestration, query and alert evaluation (Run).
	Monitor *monitor.Module
	// Node is multi-node hub/spoke.
	Node *node.Module
	// SSO is the isolated business-plane SSO module.
	SSO *sso.Module
	// Telemetry is the real-time host telemetry ring buffer hub.
	Telemetry *telemetry.Hub
	// JIT manages time-bounded privilege escalation grants.
	JIT    *jit.Module
	link   machine.Link
	finish map[string]module.Finisher // the Finisher of each pending change kind
	log    *slog.Logger
}

// Head is the newest seq of the audit chain (0 when empty).
func (a *App) Head(ctx context.Context) (int64, error) {
	return a.Audit.Head(ctx)
}

// SettleOpen settles the requests open at or below upTo, retrying every
// interval while the host agent is unavailable or still recovering a plan.
func (a *App) SettleOpen(ctx context.Context, upTo int64, every time.Duration) {
	for {
		open, err := a.Settle(ctx, upTo)
		if err == nil && open == 0 {
			return
		}
		if a.log != nil {
			a.log.Warn("open requests not settled yet", "open", open, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// Settle writes the missing audit results of the requests a previous run
// of the control service left open (intent at or below upTo, the chain head
// when this run started); it returns how many are still open. Once none
// is, it wakes the re-delivery loop, so the entries queued before are
// resumed on settled records.
func (a *App) Settle(ctx context.Context, upTo int64) (int, error) {
	open, err := machine.Settle(ctx, a.Audit, a.link, a.Planner.Pending, a.finish, upTo)
	if err == nil && open == 0 {
		a.Redeliveries.Wake()
	}
	return open, err
}

// ControlCatalog holds the control-plane operation table and setting catalog
// inspected by code generation (tools/apigen).
type ControlCatalog struct {
	Ops      map[api.Op]module.OpDef
	Settings []api.SettingItem
}

// Inspect returns the control-plane metadata catalog for tools/apigen.
// Unlike Build, it does not validate generated daemon contract metadata in
// api.Spec.Meta because apigen itself generates internal/api/opmeta_gen.go.
func Inspect() (ControlCatalog, error) {
	app, err := assemble(Deps{LoginDecoy: "apigen"}, false)
	if err != nil {
		return ControlCatalog{}, err
	}
	def := app.Dispatcher.Ops[api.OpSettingCatalog]
	res, err := def.Handler(&module.Call{Ctx: context.Background(), Params: &api.SettingCatalogParams{}})
	if err != nil {
		return ControlCatalog{}, fmt.Errorf("setting catalog: %w", err)
	}
	return ControlCatalog{
		Ops:      app.Dispatcher.Ops,
		Settings: res.(api.SettingCatalogResult).Items,
	}, nil
}

// Build assembles the control plane (the composition root of its use
// cases; the control service's main and the test worlds both call it).
func Build(d Deps) (*App, error) {
	return assemble(d, true)
}

func assemble(d Deps, checkContractClasses bool) (*App, error) {
	if d.LoginDecoy == "" {
		return nil, errors.New("control plane: no login decoy hash (made at the start)")
	}
	env := module.Env{Clock: d.Clock, IDs: d.IDs}
	challenges := &cert.Challenges{}
	cls := &opMetas{}
	az := &authz.Policy{Store: View(d.Store, func(tx port.Tx) authz.Repo { return tx }), Clock: d.Clock, Metas: cls}
	pol := &policy.Module{Env: env, Store: View(d.Store, func(tx port.Tx) policy.Repo { return tx }), Metas: cls, Authz: az}
	set := &setting.Module{Env: env, Store: View(d.Store, func(tx port.Tx) setting.Repo { return tx }), CTL: d.CTL, Daemon: d.Daemon}
	inbox := &notify.Inbox{Store: View(d.Store, func(tx port.Tx) notify.Repo { return tx })}
	id := &identity.Module{Env: env, Store: View(d.Store, func(tx port.Tx) identity.Repo { return tx }),
		Hosts: d.Hosts, Passwords: d.Passwords, Decoy: d.LoginDecoy, Inbox: inbox, Summary: az.Summary, Assignments: pol.Assignments, Values: set,
		Sessions: d.Sessions, ServiceUID: d.ServiceUID, Sealer: d.Sealer}
	ssoMod := &sso.Module{
		Env:       env,
		Store:     View(d.Store, func(tx port.Tx) sso.Repo { return tx }),
		Passwords: d.Passwords,
		Sealer:    d.Sealer,
		KeyGen:    d.KeyGen,
		Issuer:    d.OIDCIssuer,
		Decoy:     d.LoginDecoy,
		Values:    set,
	}
	note := &notify.Module{Env: env, Store: View(d.Store, func(tx port.Tx) notify.Repo { return tx }), Members: pol, Summary: az.Summary, Channels: d.Channels, Log: d.Log}
	if err := note.ValidateChannels(); err != nil {
		return nil, fmt.Errorf("control plane notification channels: %w", err)
	}
	pol.Notifier = note
	log := &audit.Log{Store: View(d.Store, AuditRepo), Clock: d.Clock}
	planner := &machine.Planner{Link: d.Daemon, Pending: View(d.Store, func(tx port.Tx) port.PendingRepo { return tx }), Clock: d.Clock}
	evlog := &events.Log{Store: View(d.Store, func(tx port.Tx) port.EventRepo { return tx }), Clock: d.Clock, Log: d.Log}
	pol.Events = evlog
	disp := &dispatch.Dispatcher{PDP: az, Audit: log,
		Daemon: d.Daemon, WebReadOnly: d.CTL.ReadOnly, Contract: contract.Fingerprint, Log: d.Log}
	svcs := &service.Module{Env: env, Store: View(d.Store, func(tx port.Tx) service.Repo { return tx }), Planner: planner, Machine: d.Daemon, Events: evlog, Requests: disp, Notifier: note}
	keys := &sshkey.Module{Env: env, Store: View(d.Store, func(tx port.Tx) sshkey.Repo { return tx }), Planner: planner, Machine: d.Daemon, Events: evlog}
	secrets := &secret.Module{Env: env, Store: View(d.Store, func(tx port.Tx) secret.Repo { return tx }), Planner: planner, Machine: d.Daemon, Events: evlog,
		Notifier: note, Redeliver: svcs}
	accts := &account.Module{Env: env, Store: View(d.Store, func(tx port.Tx) account.Repo { return tx }), Planner: planner, Machine: d.Daemon, Events: evlog, Unbind: id, Keys: keys}
	rec := &reconcile.Module{Env: env, Store: View(d.Store, func(tx port.Tx) reconcile.Repo { return tx }),
		Services: reconcile.RecordServices{Records: svcs}, Machine: d.Daemon, Planner: planner, Requests: disp,
		Notifier: note, Events: evlog, Values: set, Log: d.Log,
		ServiceFacts: svcs.ServiceFacts}
	certs := &cert.Module{Env: env, Store: View(d.Store, func(tx port.Tx) cert.Repo { return tx }), Planner: planner, Machine: d.Daemon, Events: evlog,
		ACME:     cert.ACME{Client: d.ACME, Directory: d.ACMEDirectory, Contact: d.ACMEContact, Sealer: d.Sealer, Challenges: challenges},
		Notifier: note, Values: set, Requests: disp, Log: d.Log}
	gw := &gateway.Module{Env: env, Store: View(d.Store, func(tx port.Tx) gateway.Repo { return tx }), Machine: d.Daemon, Events: evlog,
		Notifier: note, Gateway: d.Gateway, Process: d.GatewayProcess, Console: d.Console, Log: d.Log}
	certs.Changed = gw
	disc := &discovery.Module{Env: env, Store: View(d.Store, func(tx port.Tx) discovery.Repo { return tx }), Machine: d.Daemon, Records: svcs,
		Values: set, Requests: disp, Log: d.Log}
	mon := monitor.New(&monitor.Module{Env: env, Store: View(d.Store, func(tx port.Tx) monitor.Repo { return tx }), Notifier: note, Events: evlog, Values: set,
		Services: svcs, Collector: d.Daemon})
	accessMod := &access.Module{PDP: az, Targets: disp, Lookup: id.Lookup}
	auditModule := &audit.Module{Log: log}
	sshdModule := &sshd.Module{State: d.Daemon, Planner: planner, Events: evlog}
	runtimeModule := &runtimes.Module{Machine: d.Daemon, Ext: d.Daemon, Secrets: View(d.Store, func(tx port.Tx) port.SecretRepo { return tx }), Planner: planner, Events: evlog}
	pluginModule := &plugin.Module{}
	nodeMod := &node.Module{Env: env, Store: View(d.Store, func(tx port.Tx) port.NodeRepo { return tx }), Sealer: d.Sealer,
		SSOKeys: ssoMod.PublicTicketKeys, SyncSSOKeys: ssoMod.SyncVerifyKeys, RunSentinel: d.RunSentinel,
		Portable: &node.ControlPortable{
			Clock:   d.Clock,
			Policy:  View(d.Store, func(tx port.Tx) port.PolicyRepo { return tx }),
			Setting: View(d.Store, func(tx port.Tx) port.SettingRepo { return tx }),
			Gateway: View(d.Store, func(tx port.Tx) port.GatewayRepo { return tx }),
		}}
	svcs.RestoreConfirm = nodeMod
	nodeMod.Inventory = node.ServiceListInventory{List: svcs.ServiceList}
	telemHub := telemetry.NewHub(0)
	telemHub.Clock = d.Clock
	if d.Store != nil {
		telemHub.Store = View(d.Store, func(tx port.Tx) port.TelemetryRepo { return tx })
	}
	telemHub.Alert = func(ctx context.Context, nodeID, topic, severity, key string, args map[string]any) {
		sev := dnotify.Warn
		if severity == "critical" {
			sev = dnotify.Error
		}
		subject := nodeMod.NodeDisplayName(ctx, nodeID)
		var kv []string
		for k, v := range args {
			val := fmt.Sprint(v)
			if k == "node" && val == nodeID {
				val = subject
			}
			kv = append(kv, k, val)
		}
		_ = note.Notify(ctx, dnotify.Draft{
			Topic:    topic,
			Severity: sev,
			Subject:  subject,
			Title:    dnotify.T(key+".title", kv...),
			Body:     dnotify.T(key+".body", kv...),
			Audience: dnotify.Audience{Kind: dnotify.Admins},
		}, topic+":"+nodeID)
	}
	nodeMod.Telemetry = telemHub.Ingest
	telemHub.RunLocal = d.RunSentinel
	telemHub.SampleTop = d.SampleTop
	telemHub.LocalIdentity = func(ctx context.Context) (telemetry.LocalTarget, error) {
		id, active, err := nodeMod.LocalTelemetryTarget(ctx)
		if err != nil {
			return telemetry.LocalTarget{}, err
		}
		return telemetry.LocalTarget{NodeID: id, Active: active}, nil
	}
	nodeMod.OnLocalTelemetryChange = func(ctx context.Context, fromNodeID, toNodeID string) {
		telemHub.ReconcileLocal(ctx, fromNodeID, toNodeID)
	}
	jitMod := &jit.Module{Env: env, Store: View(d.Store, func(tx port.Tx) jit.Repo { return tx })}
	modules := []module.Module{id, ssoMod, pol, set, note, svcs, accts, keys, secrets, accessMod, auditModule, sshdModule, runtimeModule, evlog, rec, gw, mon, certs, pluginModule, nodeMod, disc, telemHub, jitMod}
	ops, err := Ops(modules...)
	if err != nil {
		return nil, err
	}
	if err := module.ValidateContracts(modules, controlContracts()); err != nil {
		return nil, err
	}
	if err := completeWith(ops, checkContractClasses); err != nil {
		return nil, err
	}
	if err := set.Load(configured(id, ssoMod, pol, set, note, svcs, accts, keys, secrets, auditModule, rec, gw, mon, certs, pluginModule, disc)); err != nil {
		return nil, err
	}
	disp.Ops = ops
	cls.ops = ops
	pol.Fields = cls.Fields
	az.Fields = cls.Fields
	disp.Services = svcs
	disp.DropPlan = rec.Drop
	router := nodeMod.Router()
	disp.Node = router
	nodeMod.DescribeFacts = disp.DescribeLocal
	nodeMod.DropPlan = rec.Drop
	az.LocalNode = router.LocalID
	if checkContractClasses {
		if err := az.Init(context.Background()); err != nil {
			return nil, err
		}
	}
	nodeMod.Target = func(ctx context.Context, caller module.Caller, op api.Op, raw json.RawMessage) (schema.ActionMeta, module.Resource, error) {
		spec, ok := api.Ops[op]
		if !ok {
			return schema.ActionMeta{}, module.Resource{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
		}
		params := spec.New()
		if len(raw) > 0 {
			if err := api.DecodeStrict(raw, params); err != nil {
				return schema.ActionMeta{}, module.Resource{}, err
			}
		}
		return disp.LoadLocal(ctx, caller, op, params, raw)
	}
	evlog.Subscribe(reconcile.BusinessKinds, rec.Trigger)
	handlers := feed.Handlers(note, rec, mon)
	if err := feed.ValidateHandlers(handlers, feed.ConsumedEvents(rec.Kinds())); err != nil {
		return nil, err
	}
	rd := &feed.Reader{Source: d.Daemon, Store: View(d.Store, func(tx port.Tx) feed.Repo { return tx }), Follow: evlog, Handlers: handlers,
		Clock: d.Clock, Log: d.Log}
	return &App{Dispatcher: disp, Identity: id, Policy: pol, Notify: note, Feed: rd, Reconcile: rec, Gateway: gw, Audit: log, Planner: planner, Challenges: challenges, Cert: certs, link: d.Daemon, finish: map[string]module.Finisher{service.Kind: svcs, account.Kind: accts, sshkey.Kind: keys, secret.Kind: secrets, cert.Kind: certs, cert.KindRevoke: certs.Revocations()}, Redeliveries: svcs, Discovery: disc, log: d.Log, Monitor: mon, Node: nodeMod, SSO: ssoMod, Telemetry: telemHub, JIT: jitMod}, nil
}

// configured collects the configuration items of the modules that
// declare some (module.Configurer).
func configured(mods ...module.Module) []ds.Set {
	var out []ds.Set
	for _, m := range mods {
		if c, ok := m.(module.Configurer); ok {
			out = append(out, c.Settings())
		}
	}
	return out
}

// complete checks the control plane defines exactly the operations it
// owns (api.Op.Control), each declaring its confirmation tier in its
// definition only and loading NoResource exactly when the operation
// table says it acts on nothing in particular, and that every daemon
// operation carries valid authorization metadata in api.Spec.Meta.
func complete(ops map[api.Op]module.OpDef) error {
	return completeWith(ops, true)
}

func completeWith(ops map[api.Op]module.OpDef, checkContractOpMeta bool) error {
	var problems []string
	for op, spec := range api.Ops {
		if _, ok := ops[op]; op.Control() && !ok {
			problems = append(problems, "no definition: "+string(op))
		}
		if op.Control() && spec.Result == nil {
			problems = append(problems, "no result type: "+string(op))
		}
		if op.Control() && spec.Meta.Mode != "" {
			problems = append(problems, "control-plane op declares contract OpMeta: "+string(op))
		}
		if spec.Sensitive {
			if _, err := api.RedactParams(op, spec.New()); err != nil {
				problems = append(problems, "no sensitive projection: "+string(op))
			}
		}
	}
	if checkContractOpMeta {
		_, metaProblems := daemonOpMetas()
		problems = append(problems, metaProblems...)
	}
	for op, d := range ops {
		if !op.Control() {
			problems = append(problems, "daemon op defined in the control plane: "+string(op))
		}
		spec := api.Ops[op]
		// the definition declares the confirmation tier, the operation
		// table only the host agent's
		if spec.Confirm != api.ConfirmNone {
			problems = append(problems, "confirmation tier in the operation table: "+string(op))
		}
		if noResource(d.Resource) != (spec.Resource.Of() == api.ResourceNone) {
			problems = append(problems, "resource loader does not fit target "+string(spec.Resource.Of())+": "+string(op))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("control-plane operation table: %s", strings.Join(problems, "; "))
	}
	return nil
}

// noResource reports whether l is module.NoResource.
func noResource(l module.ResourceLoader) bool {
	return reflect.ValueOf(l).Pointer() == reflect.ValueOf(module.NoResource).Pointer()
}
