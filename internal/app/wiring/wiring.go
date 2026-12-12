// Package wiring is the composition root (L4.4). It is the only app package
// that knows every module: it builds them, joins them through small
// function values, hands the operation table to the Dispatcher
// (app/dispatch) and owns the Scheduler of background loops.
package wiring

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/observe"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/outbox"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/owned"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/plan"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/secret"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/service/approval"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/sshd"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/sshkey"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/system"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Deps are the ports and settings the application needs.
type Deps struct {
	Layout     layout.Layout
	OpsUser    string
	OpsGroup   string
	Clock      port.Clock
	IDs        port.IDs
	Log        *slog.Logger
	Store      port.Store
	Files      port.Files
	Units      port.Units // sshd, system and the unit-event watcher
	Backends   port.Backends
	UnitFiles  port.UnitFiles // airctl's drop-ins (plan.apply unit.dropin.*)
	Accounts   port.Accounts
	Dropped    port.Dropped
	KeyGen     port.KeyGen
	Ports      port.Ports
	Procs      port.Processes
	Containers port.Containers
	Mounts     port.ContainerMounts
	Watcher    port.TreeWatcher
	Scanner    port.TreeScanner
	Packages   port.Packages
	Anchor     port.Anchor
	Sshd       port.Sshd
	SshUnit    string
	AptGet     string
	// Links are the TCP links' keys by name (api.LinkCTL, api.LinkRemote;
	// absent: not configured); SystemSettings the System section's
	// configured part.
	Links map[string]port.LinkKeys
	Creds port.Creds
	// CredExec is the stable airctl path units use as the credential
	// launcher (/usr/local/bin/airctl).
	CredExec string
	// CTLUID and CTLUser are the CTL service's account: its link is the
	// only caller besides local root.
	CTLUID      uint32
	CTLUser     string
	WebReadOnly bool
	// DaemonSettings are the daemon's configured settings (system.daemon.settings).
	DaemonSettings api.DaemonSettings
	// CTLUnit is the CTL service's unit ("" = no CTL service).
	CTLUnit string
	// DaemonUnit is the daemon's own unit; plans may not touch it.
	DaemonUnit string
	// GatewayRuntime is the gateway program's executor (nil: the gateway
	// is not configured and gateway.apply is unsupported); Gateway names
	// the CTL service's address.
	GatewayRuntime port.GatewayRuntime
	Gateway        gateway.Settings
}

// App is the composed application.
type App struct {
	// Ops is the merged operation table every module declared.
	Ops        map[api.Op]module.OpDef
	Dispatcher *dispatch.Dispatcher
	Scheduler  *Scheduler
	Journal    *journal.Journal
}

// Build assembles the application from the module contracts (see
// assemble.go) and checks the operation tables.
func Build(d Deps) (*App, error) {
	if d.Log == nil {
		d.Log = slog.Default()
	}
	bus := event.NewBus(scope(d.Store, func(tx port.Tx) port.EventRepo { return tx }), d.Clock, d.Log)
	j := journal.New(d.Store, d.Files, d.Layout.OpBackups(), d.Clock, d.IDs)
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
	sshdMachine := &sshd.Module{Sshd: d.Sshd, Files: d.Files, Units: d.Units, Unit: d.SshUnit}
	parts := []part{
		// notify hands the modules' notification drafts to the CTL service
		// as "notify.draft" events (the inbox lives in ctl.db).
		{module.Contract{Module: "notify", Emits: []string{"notify"}, Provides: []module.Name{"notify.notifier"}}, func(*registry) any {
			return notices{bus.For("notify")}
		}},
		{module.Contract{Module: "journal", Owns: []string{"OpRepo"}, Provides: []module.Name{"journal.stats"}},
			func(*registry) any { return j }},
		{module.Contract{Module: "event", Owns: []string{"EventRepo"}, Provides: []module.Name{"event.log"}},
			func(*registry) any { return bus }},
		{audit.Contract, func(*registry) any {
			return &audit.Module{Store: scope(d.Store, func(tx port.Tx) audit.Repo { return tx }), Anchor: d.Anchor, Log: d.Log}
		}},
		{secret.ResolverContract, func(*registry) any {
			return &secret.Resolver{Store: scope(d.Store, func(tx port.Tx) secret.Repo { return tx }), Layout: d.Layout}
		}},
		{reconcile.ObserverContract, func(r *registry) any {
			return &reconcile.Observer{Env: env(reconcile.ObserverContract, r), Backends: d.Backends, Directory: d.Accounts,
				Procs: d.Procs, Containers: d.Containers}
		}},
		{approval.ReaderContract, func(*registry) any {
			return &approval.Reader{Store: scope(d.Store, func(tx port.Tx) approval.Repo { return tx })}
		}},
		{service.CatalogContract, func(r *registry) any {
			return &service.Catalog{Env: env(service.CatalogContract, r), Store: scope(d.Store, func(tx port.Tx) service.Repo { return tx }),
				Approvals: need[service.Approvals](r, "approval.reader")}
		}},
		{approval.Contract, func(r *registry) any {
			return &approval.Module{Env: env(approval.Contract, r), Journal: journal.NewScope(j, func(tx port.Tx) approval.Repo { return tx }),
				Catalog: need[approval.Catalog](r, "service.catalog"), Directory: d.Accounts,
				Approvals: need[*approval.Reader](r, "approval.reader")}
		}},
		{service.Contract, func(r *registry) any {
			return &service.Module{Env: env(service.Contract, r), Store: scope(d.Store, func(tx port.Tx) service.Repo { return tx }),
				Journal: journal.NewScope(j, func(tx port.Tx) service.Repo { return tx }), Backends: d.Backends, Files: d.Files,
				Directory: d.Accounts, Dropped: d.Dropped, Ports: d.Ports, HostUnits: d.Units,
				Drift:     need[service.DriftObserver](r, "reconcile.observer"),
				Secrets:   need[service.SecretResolver](r, "secret.resolver"),
				Catalog:   need[*service.Catalog](r, "service.catalog"),
				Approvals: need[service.Forgetter](r, "approval.forgetter"), Builtins: builtins(d)}
		}},
		{secret.Contract, func(r *registry) any {
			return &secret.Module{Env: env(secret.Contract, r), Store: scope(d.Store, func(tx port.Tx) secret.Repo { return tx }),
				Journal: journal.NewScope(j, func(tx port.Tx) secret.Repo { return tx }), Creds: d.Creds, Files: d.Files,
				Services: need[secret.Redeliverer](r, "service.redeliverer")}
		}},
		{sshkey.Contract, func(r *registry) any {
			return &sshkey.Module{Env: env(sshkey.Contract, r), Store: scope(d.Store, func(tx port.Tx) sshkey.Repo { return tx }),
				Journal: journal.NewScope(j, func(tx port.Tx) sshkey.Repo { return tx }), Directory: d.Accounts, Dropped: d.Dropped,
				Files: d.Files, KeyGen: d.KeyGen}
		}},
		{account.Contract, func(r *registry) any {
			return &account.Module{Env: env(account.Contract, r), Store: scope(d.Store, func(tx port.Tx) account.Repo { return tx }),
				Journal:   journal.NewScope(j, func(tx port.Tx) account.Repo { return tx }),
				Directory: d.Accounts, Users: d.Accounts, Groups: d.Accounts, Sudoers: d.Accounts,
				Keys: need[account.Keys](r, "sshkey.describer")}
		}},
		{gateway.Contract, func(r *registry) any {
			return &gateway.Module{Env: env(gateway.Contract, r), Store: scope(d.Store, func(tx port.Tx) gateway.Repo { return tx }),
				Journal: journal.NewScope(j, func(tx port.Tx) gateway.Repo { return tx }), Runtime: d.GatewayRuntime,
				Files: d.Files, Units: d.Units, Settings: d.Gateway}
		}},
		{sshd.Contract, func(*registry) any { return sshdMachine }},
		{reconcile.Contract, func(r *registry) any {
			return &reconcile.Module{Env: env(reconcile.Contract, r), Store: scope(d.Store, func(tx port.Tx) reconcile.Repo { return tx }),
				Journal: journal.NewScope(j, func(tx port.Tx) reconcile.Repo { return tx }), Backends: d.Backends,
				Services: need[reconcile.Services](r, "service.catalog"), Observer: need[*reconcile.Observer](r, "reconcile.observer"), Log: d.Log}
		}},
		{monitor.Contract, func(r *registry) any {
			return &monitor.Module{Env: env(monitor.Contract, r), Store: scope(d.Store, func(tx port.Tx) monitor.Repo { return tx }),
				Services: need[monitor.Services](r, "service.catalog"), Drift: need[monitor.Drift](r, "reconcile.drift"),
				Watcher: d.Watcher, Scanner: d.Scanner, Procs: d.Procs, Mounts: d.Mounts, Units: d.Units, Log: d.Log}
		}},
		{observe.Contract, func(r *registry) any {
			return &observe.Module{Catalog: need[observe.Catalog](r, "service.catalog"), Backends: d.Backends, Procs: d.Procs, Containers: d.Containers}
		}},
		{outbox.Contract, func(r *registry) any {
			return &outbox.Module{Log: need[outbox.Log](r, "event.log")}
		}},
		{owned.Contract, func(r *registry) any {
			return &owned.Module{Env: env(owned.Contract, r), Store: scope(d.Store, func(tx port.Tx) port.OwnedRepo { return tx }),
				Journal: journal.NewScope(j, func(tx port.Tx) port.OwnedRepo { return tx }), Files: d.Files}
		}},
		{plan.Contract, func(r *registry) any {
			return &plan.Module{Env: env(plan.Contract, r), Journal: journal.NewScope(j, nothing), Owned: need[plan.Ledger](r, "owned.ledger"),
				Executors: []plan.Executor{&plan.Units{Units: d.Units, Protected: protected(d.DaemonUnit, d.CTLUnit)},
					&plan.DropIns{Files: d.Files, UnitFiles: d.UnitFiles, Units: d.Units, Root: d.Layout.Root, Protected: protected(d.DaemonUnit, d.CTLUnit)},
					sshdMachine}}
		}},
		{system.Contract, func(r *registry) any {
			return &system.Module{Env: env(system.Contract, r), Journal: journal.NewScope(j, nothing), Units: d.Units,
				Packages: d.Packages, Stats: need[system.OpStats](r, "journal.stats"), Plans: need[system.PlanLookup](r, "journal.stats"), Audit: need[system.AuditChain](r, "audit.chain"),
				Drift: need[system.DriftCount](r, "reconcile.drift"), AptGet: d.AptGet, Links: d.Links,
				CTL: system.CTLService{Unit: d.CTLUnit, Units: d.Units}, Settings: d.DaemonSettings}
		}},
	}
	built, err := assemble(parts)
	if err != nil {
		return nil, err
	}
	if err := checkContracts(parts); err != nil {
		return nil, err
	}
	disp := &dispatch.Dispatcher{Resolver: dispatch.Peers{CTLUID: d.CTLUID, CTLUser: d.CTLUser}, Audit: built["audit"].(*audit.Module), Clock: d.Clock, IDs: d.IDs, Log: d.Log}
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
	for _, p := range parts {
		v := built[p.contract.Module]
		if c, ok := v.(compensating); ok {
			c.RegisterCompensators(j)
		}
		if len(p.contract.Subscribes) > 0 {
			bus.Subscribe(sources(p.contract.Subscribes), v.(subscriber).On)
		}
	}
	svc := built["service"].(*service.Module)
	rec := built["reconcile"].(*reconcile.Module)
	sec := built["secret"].(*secret.Module)
	key := built["sshkey"].(*sshkey.Module)
	sched := &Scheduler{Log: d.Log, Journal: j, Events: bus, Audit: built["audit"].(*audit.Module), Units: d.Units,
		Watched: svc.WatchedUnits, Reconcile: rec, Monitor: built["monitor"].(*monitor.Module), Notify: notices{bus.For("notify")},
		Daemon: bus.For("daemon"), Dispatcher: disp, Owned: built["owned"].(*owned.Module),
		Sweeps: []func(context.Context) error{sec.Sweep, key.Sweep, svc.CheckStored}}
	return &App{Ops: defs, Dispatcher: disp, Scheduler: sched, Journal: j}, nil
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
	emitted := map[string]bool{event.UnitState.Source(): true, "daemon": true}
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
			if d.Class.String() == "invalid" {
				problems = append(problems, "no policy class: "+string(d.Op))
			}
			if d.Effect.String() == "invalid" {
				problems = append(problems, "no effect: "+string(d.Op))
			}
			if d.Effect.Write() != (d.Confirm != module.ConfirmNone) || d.Confirm.String() == "invalid" {
				problems = append(problems, "confirmation tier "+d.Confirm.String()+" does not fit effect "+d.Effect.String()+": "+string(d.Op))
			}
			if (d.Confirm == module.ConfirmUpstream) != (d.Class == access.LinkOnly && d.Effect.Write()) {
				problems = append(problems, "confirmation tier upstream is for link-only writes, and link-only writes take it: "+string(d.Op))
			}
			if (d.Confirm == module.ConfirmInternal) != (d.Class == access.InternalOnly && d.Effect.Write()) {
				problems = append(problems, "confirmation tier internal is for internal-only writes, and internal-only writes take it: "+string(d.Op))
			}
			if d.Effect != module.Journaled && d.Recover.Verify != nil {
				problems = append(problems, "recoverer on a non-journaled op: "+string(d.Op))
			}
			if d.Op.Control() {
				problems = append(problems, "control-plane op defined in the daemon: "+string(d.Op))
			}
			defs[d.Op] = d
		}
	}
	for op := range api.Ops {
		if op == api.OpAccessDescribe || op == api.OpAccessClasses || op.Control() {
			continue // the dispatcher answers access.describe and access.classes itself; the CTL service owns the control-plane ops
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

// builtins are airctl's own services the configuration names, each with
// the commands of the module that manages it.
func builtins(d Deps) []service.Builtin {
	var out []service.Builtin
	if d.CTLUnit != "" {
		out = append(out, service.Builtin{Name: "ctl", Unit: d.CTLUnit, Manage: "airctl system ctl restart"})
	}
	if d.Gateway.Unit != "" {
		out = append(out, service.Builtin{Name: "gateway", Unit: d.Gateway.Unit, Manage: "airctl gateway status|restart"})
	}
	return out
}

// notices hands the daemon's notifications to the CTL service: each draft
// is a "notify" event the CTL service reads (event_cursor) into its inbox.
type notices struct{ pub event.Publisher }

func (n notices) Notify(ctx context.Context, d dn.Draft) {
	b, err := json.Marshal(d)
	if err != nil {
		return
	}
	n.pub.Publish(ctx, "notify.draft", d.Topic, string(b))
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
