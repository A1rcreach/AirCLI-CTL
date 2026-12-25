// Package wiring is the composition root (L4.3). It is the only app package
// that knows every module: it builds them, joins them through small
// function values, hands the operation table to the Dispatcher
// (app/dispatch) and owns the Scheduler of background loops.
package wiring

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	applayout "github.com/A1rcreach/AirCLI-CTL/internal/app/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/linkca"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/observe"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/outbox"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/owned"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/placement"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/plan"
	svcregistry "github.com/A1rcreach/AirCLI-CTL/internal/app/registry"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/sshd"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/system"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/task"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	poutbox "github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Deps are the ports and settings the application needs.
type Deps struct {
	Layout    layout.Layout
	OpsUser   string
	OpsGroup  string
	Clock     clock.Clock
	IDs       ids.IDs
	Log       *slog.Logger
	Store     port.Store
	Files     spi.Files
	Units     spi.Units // sshd, system and the unit-event watcher
	Backends  spi.Backends
	UnitFiles spi.UnitFiles // airctl's drop-ins (plan.apply unit.dropin.*)
	Accounts  spi.Accounts
	Dropped   spi.Dropped
	KeyGen    spi.KeyGen
	Ports     spi.Ports
	Procs     spi.Processes
	Signal    spi.Signaler // process.stop
	Watcher   spi.TreeWatcher
	Scanner   spi.TreeScanner
	Packages  spi.Packages
	Sink      spi.Anchor
	// PrivilegedServices may run as root (registration and drop-in).
	PrivilegedServices []string
	Sshd               spi.Sshd
	SshUnit            string
	AptGet             string
	// Links are the TCP links' certificates by name (api.ChannelCTL, api.ChannelRemote;
	// absent: not configured); system.config.show reports their generation.
	Links map[string]*linkca.Link
	// LinkCA is the host agent's link CA (nil: neither the TCP link nor a remote CLI entry
	// chooses mutual_tls).
	LinkCA *linkca.CA
	Creds  spi.Creds
	// CredExec is the stable airctl path units use as the credential
	// launcher (/usr/local/bin/airctl).
	CredExec string
	// CTLUID and CTLUser are the control service's account: its link is the
	// only caller besides local root.
	CTLUID      uint32
	CTLUser     string
	WebReadOnly bool
	// AgentSettings are the host agent's configured settings (system.agent.settings).
	AgentSettings api.AgentSettings
	// ControlUnit is the control service's unit ("" = no control service).
	ControlUnit string
	// MasterKeyDropIn is the CTL unit's drop-in loading its master key
	// ("" = no control service).
	MasterKeyDropIn string
	// DaemonUnit is the host agent's own unit; plans may not touch it.
	DaemonUnit string
	// AgentSocket, GatewayHTTPSocket and GatewayHTTPSSocket are the other
	// own units plans may not touch.
	AgentSocket, GatewayHTTPSocket, GatewayHTTPSSocket string
	// PlacementRoot and PlacementUser configure system.cert.place (""
	// root: not configured).
	PlacementRoot, PlacementUser string
	// Metrics and ProcessTop run inside the host agent so the control plane
	// never touches /proc, sysfs, D-Bus, docker.sock, or smartctl directly.
	Metrics    spi.HostMetricsSampler
	ProcessTop spi.HostProcessTop
}

// App is the composed application.
type App struct {
	// Ops is the merged operation table every module declared.
	Ops        map[api.Op]module.OpDef
	Dispatcher *dispatch.Dispatcher
	Scheduler  *Scheduler
	Journal    *journal.Journal
	// Intents are the machine intents plan.apply executes (every one has
	// a crash case in the acceptance suite).
	Intents []api.Intent
}

// Build assembles the application from the module contracts (see
// assemble.go) and checks the operation tables.
func Build(d Deps) (*App, error) {
	if d.Log == nil {
		d.Log = slog.Default()
	}
	bus := event.NewBus(scope(d.Store, func(tx port.Tx) port.EventRepo { return tx }), d.Clock, d.Log)
	var hostOutbox *poutbox.Relay
	if d.Store != nil && d.Clock != nil && d.IDs != nil {
		hostOutbox = poutbox.NewRelay(poutbox.Config{
			Store: hostOutboxStore{store: d.Store},
			Now:   d.Clock.Now,
			NewID: d.IDs.New,
			Log:   d.Log,
		})
	}
	j := journal.New(d.Store, d.Files, d.Layout.OperationBackups(), d.Clock, d.IDs)
	// env gives a module the shared settings and a publisher limited to
	// the event sources its contract declares.
	env := func(c module.Contract, r *registry) module.Env {
		e := module.Env{Layout: d.Layout, OpsUser: d.OpsUser, OpsGroup: d.OpsGroup, Clock: d.Clock, IDs: d.IDs,
			Events: bus.For(c.Emits...), CredExec: d.CredExec}
		if slices.Contains(c.Requires, "notify.notifier") {
			e.Notifier = notices{bus.For("notify")}
		}
		return e
	}
	siteCerts := &plan.SiteCerts{Creds: d.Creds, Files: d.Files, Layout: d.Layout, Clock: d.Clock, IDs: d.IDs}
	hostsExec := &plan.Hosts{Directory: d.Accounts, Users: d.Accounts, Groups: d.Accounts, Sudoers: d.Accounts, Clock: d.Clock, IDs: d.IDs, Journal: j, OpsUser: d.OpsUser, OpsGroup: d.OpsGroup}
	var placer system.Placement
	if d.PlacementRoot != "" {
		placer = &placement.Placer{Root: d.PlacementRoot, User: d.PlacementUser, Directory: d.Accounts, Files: d.Files, Creds: d.Creds, Keys: siteCerts}
	}
	sshdMachine := &sshd.Module{Sshd: d.Sshd, Files: d.Files, Units: d.Units, Unit: d.SshUnit}
	parts := []part{
		// notify hands the modules' notification drafts to the control service
		// as "notify.drafted" events (the inbox lives in ctl.db).
		{module.Contract{Module: "notify", Emits: []string{"notify"}, Provides: []module.Name{"notify.notifier"}}, func(*registry) any {
			return notices{bus.For("notify")}
		}},
		{module.Contract{Module: "journal", Owns: []string{"OpRepo"}, Provides: []module.Name{"journal.stats"}},
			func(*registry) any { return j }},
		{module.Contract{Module: "event", Owns: []string{"EventRepo"}, Provides: []module.Name{"event.log"}},
			func(*registry) any { return bus }},
		{audit.Contract, func(*registry) any {
			return &audit.Module{Store: scope(d.Store, func(tx port.Tx) audit.Repo { return tx }), Sink: d.Sink, Log: d.Log}
		}},
		{svcregistry.Contract, func(*registry) any {
			return &svcregistry.Registry{Store: scope(d.Store, func(tx port.Tx) port.RegistryRepo { return tx })}
		}},
		{sshd.Contract, func(*registry) any { return sshdMachine }},
		{applayout.Contract, func(r *registry) any {
			return &applayout.Module{Env: env(applayout.Contract, r), Store: scope(d.Store, func(tx port.Tx) port.LayoutRepo { return tx }),
				Services: need[applayout.Services](r, "service.registry")}
		}},
		{monitor.Contract, func(r *registry) any {
			return &monitor.Module{Env: env(monitor.Contract, r), Store: scope(d.Store, func(tx port.Tx) monitor.Repo { return tx }),
				Services: need[monitor.Services](r, "service.registry"), Roots: need[port.RootCatalog](r, "layout.roots"),
				Watcher: d.Watcher, Scanner: d.Scanner, Procs: d.Procs, Units: d.Units, Observers: d.Backends, Runtimes: d.Backends, Log: d.Log}
		}},
		{observe.Contract, func(r *registry) any {
			return &observe.Module{Env: env(observe.Contract, r), Root: d.Layout.Root, Registry: need[observe.Registry](r, "service.registry"), Backends: d.Backends, Units: d.Units,
				Procs: d.Procs, Directory: d.Accounts, Sudo: d.Accounts, Dropped: d.Dropped, Files: d.Files, Creds: d.Creds,
				Roots: need[port.RootCatalog](r, "layout.roots"), Metrics: d.Metrics, ProcessTop: d.ProcessTop, Host: observe.Host{Root: d.Layout.Root, OpsUser: d.OpsUser, OpsGroup: d.OpsGroup, CredExec: d.CredExec,
					ServiceBackups: d.Layout.ServiceBackups(), Keys: d.Layout.Keys(), ServiceSecrets: d.Layout.ServiceSecrets(), Units: map[string]string{"control": d.ControlUnit},
					PlacementRoot: d.PlacementRoot}}
		}},
		{outbox.Contract, func(r *registry) any {
			return &outbox.Module{Log: need[outbox.Log](r, "event.log")}
		}},
		{owned.Contract, func(r *registry) any {
			return &owned.Module{Env: env(owned.Contract, r), Store: scope(d.Store, func(tx port.Tx) port.OwnedRepo { return tx }),
				Journal: journal.NewScope(j, func(tx port.Tx) port.OwnedRepo { return tx }), Files: d.Files}
		}},
		{plan.Contract, func(r *registry) any {
			m := &plan.Module{Env: env(plan.Contract, r), Journal: journal.NewScope(j, nothing), Owned: need[plan.Ledger](r, "owned.ledger"), Audit: need[plan.PlanAudit](r, "audit.chain"),
				Executors: []plan.Executor{&plan.Lifecycle{Store: scope(d.Store, func(tx port.Tx) port.RegistryRepo { return tx }), Backends: d.Backends},
					&plan.Runtimes{Backends: d.Backends},
					&plan.Extensions{Store: scope(d.Store, func(tx port.Tx) port.RegistryRepo { return tx }), Backends: d.Backends},
					&plan.Processes{Store: scope(d.Store, func(tx port.Tx) port.RegistryRepo { return tx }), Procs: d.Procs, Signal: d.Signal,
						Transient: d.Units, Directory: d.Accounts, Grace: plan.DefaultGrace},
					&plan.Secrets{Creds: d.Creds, Files: d.Files, UnitFiles: d.UnitFiles, Layout: d.Layout},
					&plan.Credentials{Creds: d.Creds, Files: d.Files, Layout: d.Layout, IDs: d.IDs},
					&plan.LinkCA{CA: certAuthority(d.LinkCA), CTL: ctlLink(d.Links)},
					siteCerts,
					&plan.Keys{Directory: d.Accounts, Dropped: d.Dropped, Files: d.Files, KeyGen: d.KeyGen, Layout: d.Layout, OpsUser: d.OpsUser},
					&plan.Hosts{Directory: d.Accounts, Users: d.Accounts, Groups: d.Accounts, Sudoers: d.Accounts, Clock: d.Clock, IDs: d.IDs, Journal: j, OpsUser: d.OpsUser, OpsGroup: d.OpsGroup},
					&plan.DropIns{Files: d.Files, UnitFiles: d.UnitFiles, Units: d.Units, Store: scope(d.Store, func(tx port.Tx) port.RegistryRepo { return tx }), Root: d.Layout.Root, Roots: need[port.RootCatalog](r, "layout.roots"), OpsUser: d.OpsUser, OpsGroup: d.OpsGroup, Protected: protected(d.DaemonUnit, d.AgentSocket, d.GatewayHTTPSocket, d.GatewayHTTPSSocket, d.ControlUnit), Privileged: d.PrivilegedServices},
					&plan.Services{Store: scope(d.Store, func(tx port.Tx) port.RegistryRepo { return tx }), Files: d.Files, Dropped: d.Dropped,
						Directory: d.Accounts, Layout: d.Layout, OpsUser: d.OpsUser, OpsGroup: d.OpsGroup, Clock: d.Clock, Privileged: d.PrivilegedServices, Protected: protected(d.DaemonUnit, d.AgentSocket, d.GatewayHTTPSocket, d.GatewayHTTPSSocket, d.ControlUnit),
						Roots: need[port.RootCatalog](r, "layout.roots")},
					sshdMachine}}
			return m
		}},
		{task.Contract, func(r *registry) any {
			return &task.Module{Env: env(task.Contract, r), Store: scope(d.Store, func(tx port.Tx) task.Repo { return tx }), Outbox: hostOutbox, Journal: journal.NewScope(j, nothing), Backends: d.Backends, Files: d.Files, Creds: d.Creds, Log: d.Log}
		}},
		{system.Contract, func(r *registry) any {
			return &system.Module{Env: env(system.Contract, r), Journal: journal.NewScope(j, nothing), Units: d.Units,
				Packages: d.Packages, Stats: need[system.OpStats](r, "journal.stats"), Plans: need[system.PlanLookup](r, "journal.stats"), Audit: need[system.AuditChain](r, "audit.chain"),
				AptGet: d.AptGet, Links: channelCerts(d.Links), LinkCA: systemLinkCA(d.LinkCA), SiteKeys: siteCerts, Placement: placer,
				CTL: system.CTLService{Unit: d.ControlUnit, Units: d.Units, Key: system.MasterKey{Seal: &plan.Credentials{Creds: d.Creds, Files: d.Files, Layout: d.Layout, IDs: d.IDs},
					Files: d.Files, Owned: need[system.Ledger](r, "owned.ledger"), DropIn: d.MasterKeyDropIn,
					Current: d.Layout.CredFile(api.CTLMasterKeyOwner, api.CTLMasterKey), Next: d.Layout.CredFile(api.CTLMasterKeyOwner, api.CTLMasterKeyNext)}},
				Settings: d.AgentSettings}
		}},
	}
	built, err := assemble(parts)
	if err != nil {
		return nil, err
	}
	if err := checkContracts(parts); err != nil {
		return nil, err
	}
	disp := &dispatch.Dispatcher{Resolver: dispatch.Peers{CTLUID: d.CTLUID, CTLUser: d.CTLUser}, Audit: built["audit"].(*audit.Module), Clock: d.Clock, IDs: d.IDs, Log: d.Log, HostWrites: module.NewHostWriteFactory(j)}
	defs, err := tables(opTables(parts, built)...)
	if err != nil {
		return nil, err
	}
	disp.SetOps(defs)
	for op, def := range defs {
		if def.Effect == module.Journaled {
			j.Recoverer(string(op), def.Recover)
		}
	}
	// system.cert.keygen is a read that leaves a journal record (the name
	// and the key's fingerprint) and changes no file: a crash leaves
	// nothing to undo
	j.Recoverer(string(api.OpSystemCertKeygen), journal.Recoverer{})
	// the work a receipt promised (the control service's restart, a long task)
	j.Recoverer(module.PromiseType, module.Promises{Journal: journal.NewScope(j, nothing), Log: bus,
		Owners: map[string]module.Promised{system.Owner: built["system"].(*system.Module).Promised(), task.Owner: built["task"].(*task.Module).Promised()}}.Recoverer())
	planExecutors := map[any]bool{}
	for _, e := range built["plan"].(*plan.Module).Executors {
		planExecutors[e] = true
	}
	for _, p := range parts {
		v := built[p.contract.Module]
		if c, ok := v.(compensating); ok && !planExecutors[v] {
			c.RegisterCompensators(j)
		}
		if len(p.contract.Subscribes) > 0 {
			bus.Subscribe(sources(p.contract.Subscribes), v.(subscriber).On)
		}
	}
	built["layout"].(*applayout.Module).Changed = built["monitor"].(*monitor.Module).RootsChanged
	reg := built["registry"].(*svcregistry.Registry)
	if hostOutbox != nil {
		built["task"].(*task.Module).RegisterOutbox(hostOutbox)
	}
	sched := &Scheduler{Log: d.Log, Journal: j, Outbox: hostOutbox, Events: bus, Audit: built["audit"].(*audit.Module), Units: d.Units,
		Watched: reg.WatchedUnits, Monitor: built["monitor"].(*monitor.Module), Notify: notices{bus.For("notify")},
		Daemon: bus.For("agent"), Owned: built["owned"].(*owned.Module), Observe: built["observe"].(*observe.Module),
		JITSudoers: hostsExec, Now: func() int64 { return d.Clock.Now().Unix() }}
	return &App{Ops: defs, Dispatcher: disp, Scheduler: sched, Journal: j, Intents: built["plan"].(*plan.Module).Intents()}, nil
}

// nothing is the view of a module that owns no table.
func nothing(port.Tx) struct{} { return struct{}{} }

// opTables collects the operation tables of the built parts.
func opTables(parts []part, built map[string]any) [][]module.OpDef {
	var out [][]module.OpDef
	for _, p := range parts {
		if o, ok := built[p.contract.Module].(interface{ Ops() []module.OpDef }); ok {
			out = append(out, o.Ops())
		}
	}
	return out
}

// sources matches the events of the listed sources.
func sources(list []string) event.Filter {
	return func(k event.Kind) bool { return slices.Contains(list, k.Source()) }
}

// subscriber reacts to the events its contract subscribes to.
type subscriber interface {
	On(ctx context.Context, e event.Event)
}

// compensating modules record undo steps of their own kinds.
type compensating interface{ RegisterCompensators(*journal.Journal) }

// checkContracts enforces what the contracts declare beyond dependencies:
// every repository has exactly one owner, and every subscribed event
// source is emitted by some part (or is the unit signal source).
func checkContracts(parts []part) error {
	var problems []string
	owner := map[string]string{}
	emitted := map[string]bool{event.Kind(api.EventUnitState).Source(): true, "agent": true}
	for _, p := range parts {
		for _, r := range p.contract.Owns {
			if o, dup := owner[r]; dup {
				problems = append(problems, fmt.Sprintf("%s is owned by both %s and %s", r, o, p.contract.Module))
			}
			owner[r] = p.contract.Module
		}
		for _, s := range p.contract.Emits {
			emitted[s] = true
		}
	}
	for _, p := range parts {
		for _, s := range p.contract.Subscribes {
			if !emitted[s] {
				problems = append(problems, fmt.Sprintf("%s subscribes to %s, which nothing emits", p.contract.Module, s))
			}
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("module contracts: %s", strings.Join(problems, "; "))
	}
	return nil
}

// tables merges the operation tables and enforces: every API operation
// has exactly one complete definition with a valid class and effect, and
// only journaled operations declare a recoverer.
func tables(tabs ...[]module.OpDef) (map[api.Op]module.OpDef, error) {
	defs := map[api.Op]module.OpDef{}
	var problems []string
	for _, tab := range tabs {
		for _, d := range tab {
			if _, dup := defs[d.Op]; dup {
				problems = append(problems, "duplicate definition: "+string(d.Op))
			}
			if d.Resource == nil || d.Handler == nil {
				problems = append(problems, "incomplete definition: "+string(d.Op))
			}
			if !d.Meta.Valid() {
				problems = append(problems, "no policy class: "+string(d.Op))
			}
			if d.Effect.String() == "invalid" {
				problems = append(problems, "no effect: "+string(d.Op))
			}
			// the operation table exports the web confirmation tier: every
			// write an account can send has one, nothing else does
			if c := api.Ops[d.Op].Confirm; (d.Effect.Write() && d.Meta.Mode != access.ModeInternal) != (c != api.ConfirmNone) || c.String() == "invalid" {
				problems = append(problems, "confirmation tier "+c.String()+" does not fit effect "+d.Effect.String()+" and mode "+d.Meta.Mode.String()+": "+string(d.Op))
			}
			if d.Effect != module.Journaled && d.Recover.Verify != nil {
				problems = append(problems, "recoverer on a non-journaled op: "+string(d.Op))
			}
			if d.Op.Control() {
				problems = append(problems, "control-plane op defined in the host agent: "+string(d.Op))
			}
			if d.Resource != nil && noResource(d.Resource) != (api.Ops[d.Op].Resource.Of() == api.ResourceNone) {
				problems = append(problems, "resource loader does not fit target "+string(api.Ops[d.Op].Resource.Of())+": "+string(d.Op))
			}
			defs[d.Op] = d
		}
	}
	for op, spec := range api.Ops {
		if !op.Control() && spec.Result == nil {
			problems = append(problems, "no result type: "+string(op))
		}
		if op == api.OpStateTarget || op.Control() {
			continue // the dispatcher answers state.target itself; the control service owns the control-plane ops
		}
		if _, ok := defs[op]; !ok {
			problems = append(problems, "no definition: "+string(op))
		}
	}
	for op := range defs {
		if _, ok := api.Ops[op]; !ok {
			problems = append(problems, "definition for unknown op: "+string(op))
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return nil, fmt.Errorf("operation tables disagree: %s", strings.Join(problems, "; "))
	}
	return defs, nil
}

// scoped is a UnitOfWork over the repositories R a consumer is granted.
type scoped[R any] struct {
	store port.Store
	view  func(port.Tx) R
}

func (s scoped[R]) Read(ctx context.Context, fn func(R) error) error {
	return s.store.Read(ctx, func(tx port.Tx) error { return fn(s.view(tx)) })
}

func (s scoped[R]) Write(ctx context.Context, fn func(R) error) error {
	return s.store.Write(ctx, func(tx port.Tx) error { return fn(s.view(tx)) })
}

// scope narrows the store to the repositories view selects.
func scope[R any](store port.Store, view func(port.Tx) R) port.UnitOfWork[R] {
	return scoped[R]{store, view}
}

// notices hands the host agent's notifications to the control service: each draft
// is a "notify" event the control service reads (event_cursor) into its inbox.
type notices struct{ pub event.Publisher }

func (n notices) Notify(ctx context.Context, d api.NotifyDraft) {
	b, err := json.Marshal(d)
	if err != nil {
		return
	}
	n.pub.Publish(ctx, api.EventNotifyDraft, d.Topic, string(b))
}

// protected lists the units no plan may touch (empty names dropped).
func protected(units ...string) []string {
	var out []string
	for _, u := range units {
		if u != "" {
			out = append(out, u)
		}
	}
	return out
}

// certAuthority, systemLinkCA and ctlLink hand the link CA and the CTL
// link's certificate to their users as interfaces, nil when there is none.
func certAuthority(ca *linkca.CA) plan.CertAuthority {
	if ca == nil {
		return nil
	}
	return ca
}

func systemLinkCA(ca *linkca.CA) system.LinkCA {
	if ca == nil {
		return nil
	}
	return ca
}

func ctlLink(links map[string]*linkca.Link) plan.LinkRotator {
	if l, ok := links[api.ChannelCTL]; ok {
		return l
	}
	return nil
}

// channelCerts is the system module's view of the links' certificates.
func channelCerts(links map[string]*linkca.Link) map[string]system.ChannelCert {
	out := map[string]system.ChannelCert{}
	for name, l := range links {
		out[name] = l
	}
	return out
}

// noResource reports whether l is module.NoResource.
func noResource(l module.ResourceLoader) bool {
	return reflect.ValueOf(l).Pointer() == reflect.ValueOf(module.NoResource).Pointer()
}

type hostOutboxStore struct{ store port.Store }

func (s hostOutboxStore) ClaimDueOutbox(ctx context.Context, now int64, leaseToken string, leaseUntil int64, limit int) ([]poutbox.Record, error) {
	var out []poutbox.Record
	err := s.store.Write(ctx, func(tx port.Tx) error {
		var err error
		out, err = tx.ClaimDueOutbox(now, leaseToken, leaseUntil, limit)
		return err
	})
	return out, err
}

func (s hostOutboxStore) MarkOutboxSent(ctx context.Context, id, leaseToken string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error { return tx.MarkOutboxSent(id, leaseToken, now) })
}

func (s hostOutboxStore) MarkOutboxRetry(ctx context.Context, id, leaseToken string, attempts int, nextAttemptAt int64, lastErr string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error {
		return tx.MarkOutboxRetry(id, leaseToken, attempts, nextAttemptAt, lastErr, now)
	})
}

func (s hostOutboxStore) MarkOutboxDead(ctx context.Context, id, leaseToken string, attempts int, lastErr string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error {
		return tx.MarkOutboxDead(id, leaseToken, attempts, lastErr, now)
	})
}

func (s hostOutboxStore) ResetLeasedOutbox(ctx context.Context, now int64) (int64, error) {
	var n int64
	err := s.store.Write(ctx, func(tx port.Tx) error {
		var err error
		n, err = tx.ResetLeasedOutbox(now)
		return err
	})
	return n, err
}
