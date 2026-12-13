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
	"slices"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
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
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Deps are the ports and settings the application needs.
type Deps struct {
	Layout     layout.Layout
	OpsUser    string
	OpsGroup   string
	Clock      clock.Clock
	IDs        ids.IDs
	Log        *slog.Logger
	Store      port.Store
	Files      spi.Files
	Units      spi.Units // sshd, system and the unit-event watcher
	Backends   spi.Backends
	UnitFiles  spi.UnitFiles // airctl's drop-ins (plan.apply unit.dropin.*)
	Accounts   spi.Accounts
	Dropped    spi.Dropped
	KeyGen     spi.KeyGen
	Ports      spi.Ports
	Procs      spi.Processes
	Containers spi.Containers
	Mounts     spi.ContainerMounts
	Watcher    spi.TreeWatcher
	Scanner    spi.TreeScanner
	Packages   spi.Packages
	Sink       spi.Anchor
	// PrivilegedServices may run as root (registration and drop-in).
	PrivilegedServices []string
	Sshd               spi.Sshd
	SshUnit            string
	AptGet             string
	// Links are the TCP links' keys by name (api.LinkCTL, api.LinkRemote;
	// absent: not configured); SystemSettings the System section's
	// configured part.
	Links map[string]spi.LinkKeys
	// LinkCA is the daemon's link CA (nil: no link or remote CLI entry
	// chooses mutual_tls).
	LinkCA *linkca.CA
	Creds  spi.Creds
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
	// MasterKeyDropIn is the CTL unit's drop-in loading its master key
	// ("" = no CTL service).
	MasterKeyDropIn string
	// DaemonUnit is the daemon's own unit; plans may not touch it.
	DaemonUnit string
	// Gateway is the gateway as the daemon runs it, from its
	// configuration (nil: the gateway is not configured and its intents
	// are refused). Its unit is the daemon's own kind: generic plans may
	// not touch it; it is watched like the registered services' units.
	Gateway *machine.Gateway
	// PlacementRoot and PlacementUser configure system.cert.place (""
	// root: not configured).
	PlacementRoot, PlacementUser string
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
	siteCerts := &plan.SiteCerts{Creds: d.Creds, Files: d.Files, Layout: d.Layout, Clock: d.Clock, IDs: d.IDs}
	var placer system.Placement
	if d.PlacementRoot != "" {
		placer = &placement.Placer{Root: d.PlacementRoot, User: d.PlacementUser, Directory: d.Accounts, Files: d.Files, Creds: d.Creds, Keys: siteCerts}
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
			return &audit.Module{Store: scope(d.Store, func(tx port.Tx) audit.Repo { return tx }), Sink: d.Sink, Log: d.Log}
		}},
		{svcregistry.Contract, func(*registry) any {
			return &svcregistry.Registry{Store: scope(d.Store, func(tx port.Tx) port.RegistryRepo { return tx })}
		}},
		{sshd.Contract, func(*registry) any { return sshdMachine }},
		{monitor.Contract, func(r *registry) any {
			return &monitor.Module{Env: env(monitor.Contract, r), Store: scope(d.Store, func(tx port.Tx) monitor.Repo { return tx }),
				Services: need[monitor.Services](r, "service.registry"),
				Watcher:  d.Watcher, Scanner: d.Scanner, Procs: d.Procs, Mounts: d.Mounts, Units: d.Units, Log: d.Log}
		}},
		{observe.Contract, func(r *registry) any {
			return &observe.Module{Root: d.Layout.Root, Registry: need[observe.Registry](r, "service.registry"), Backends: d.Backends, Units: d.Units,
				Procs: d.Procs, Containers: d.Containers, Directory: d.Accounts, Dropped: d.Dropped, Files: d.Files, Creds: d.Creds,
				Host: observe.Host{Root: d.Layout.Root, OpsUser: d.OpsUser, OpsGroup: d.OpsGroup, CredExec: d.CredExec,
					Backups: d.Layout.Archives(), Keys: d.Layout.Keys(), State: d.Layout.State(), Units: map[string]string{"ctl": d.CTLUnit, "gateway": gatewayUnit(d.Gateway)},
					GatewayGroup: gatewayGroup(d.Gateway), PlacementRoot: d.PlacementRoot}}
		}},
		{outbox.Contract, func(r *registry) any {
			return &outbox.Module{Log: need[outbox.Log](r, "event.log")}
		}},
		{owned.Contract, func(r *registry) any {
			return &owned.Module{Env: env(owned.Contract, r), Store: scope(d.Store, func(tx port.Tx) port.OwnedRepo { return tx }),
				Journal: journal.NewScope(j, func(tx port.Tx) port.OwnedRepo { return tx }), Files: d.Files}
		}},
		{plan.Contract, func(r *registry) any {
			gateway := &plan.Gateway{Spec: d.Gateway, Files: d.Files, UnitFiles: d.UnitFiles, Units: d.Units, Directory: d.Accounts,
				Store: scope(d.Store, func(tx port.Tx) port.RegistryRepo { return tx }), OpsUser: d.OpsUser, Env: env(plan.Contract, r)}
			m := &plan.Module{Env: env(plan.Contract, r), Journal: journal.NewScope(j, nothing), Owned: need[plan.Ledger](r, "owned.ledger"), Audit: need[plan.PlanAudit](r, "audit.chain"),
				Executors: []plan.Executor{&plan.Units{Units: d.Units, Protected: protected(d.DaemonUnit, d.CTLUnit, gatewayUnit(d.Gateway))},
					&plan.Secrets{Creds: d.Creds, Files: d.Files, UnitFiles: d.UnitFiles, Layout: d.Layout},
					&plan.Credentials{Creds: d.Creds, Files: d.Files, Layout: d.Layout, IDs: d.IDs},
					&plan.LinkCA{CA: certAuthority(d.LinkCA)},
					siteCerts,
					&plan.Keys{Directory: d.Accounts, Dropped: d.Dropped, Files: d.Files, KeyGen: d.KeyGen, Layout: d.Layout, OpsUser: d.OpsUser},
					&plan.Hosts{Directory: d.Accounts, Users: d.Accounts, Groups: d.Accounts, Sudoers: d.Accounts, OpsUser: d.OpsUser, OpsGroup: d.OpsGroup, CTLUser: d.CTLUser, GatewayGroup: gatewayGroup(d.Gateway)},
					&plan.DropIns{Files: d.Files, UnitFiles: d.UnitFiles, Units: d.Units, Store: scope(d.Store, func(tx port.Tx) port.RegistryRepo { return tx }), Root: d.Layout.Root, OpsUser: d.OpsUser, OpsGroup: d.OpsGroup, Protected: protected(d.DaemonUnit, d.CTLUnit, gatewayUnit(d.Gateway)), Privileged: d.PrivilegedServices},
					&plan.Services{Store: scope(d.Store, func(tx port.Tx) port.RegistryRepo { return tx }), Files: d.Files, Dropped: d.Dropped,
						Directory: d.Accounts, Layout: d.Layout, OpsUser: d.OpsUser, OpsGroup: d.OpsGroup, Clock: d.Clock, Privileged: d.PrivilegedServices},
					gateway,
					sshdMachine}}
			gateway.Plans = m
			return m
		}},
		{system.Contract, func(r *registry) any {
			return &system.Module{Env: env(system.Contract, r), Journal: journal.NewScope(j, nothing), Units: d.Units,
				Packages: d.Packages, Stats: need[system.OpStats](r, "journal.stats"), Plans: need[system.PlanLookup](r, "journal.stats"), Audit: need[system.AuditChain](r, "audit.chain"),
				AptGet: d.AptGet, Links: d.Links, Remote: remoteCerts(d.LinkCA), SiteKeys: siteCerts, Placement: placer,
				CTL: system.CTLService{Unit: d.CTLUnit, Units: d.Units, Key: system.MasterKey{Seal: &plan.Credentials{Creds: d.Creds, Files: d.Files, Layout: d.Layout, IDs: d.IDs},
					Files: d.Files, Owned: need[system.Ledger](r, "owned.ledger"), DropIn: d.MasterKeyDropIn,
					Current: d.Layout.CredFile(api.CTLMasterKeyOwner, api.CTLMasterKey), Next: d.Layout.CredFile(api.CTLMasterKeyOwner, api.CTLMasterKeyNext)}},
				Settings: d.DaemonSettings}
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
	// system.cert.keygen is a read that leaves a journal record (the name
	// and the key's fingerprint) and changes no file: a crash leaves
	// nothing to undo
	j.Recoverer(string(api.OpSystemCertKeygen), journal.Recoverer{})
	// the work a receipt promised (gateway restart and uninstall, the CTL
	// service's restart)
	j.Recoverer(module.PromiseType, module.Promises{Journal: journal.NewScope(j, nothing), Log: bus,
		Owners: map[string]module.Promised{plan.Owner: built["plan"].(*plan.Module).Promised(), system.Owner: built["system"].(*system.Module).Promised()}}.Recoverer())
	for _, p := range parts {
		v := built[p.contract.Module]
		if c, ok := v.(compensating); ok {
			c.RegisterCompensators(j)
		}
		if len(p.contract.Subscribes) > 0 {
			bus.Subscribe(sources(p.contract.Subscribes), v.(subscriber).On)
		}
	}
	reg := built["registry"].(*svcregistry.Registry)
	sched := &Scheduler{Log: d.Log, Journal: j, Events: bus, Audit: built["audit"].(*audit.Module), Units: d.Units,
		Watched: watched(reg.WatchedUnits, gatewayUnit(d.Gateway)), Monitor: built["monitor"].(*monitor.Module), Notify: notices{bus.For("notify")},
		Daemon: bus.For("daemon"), Owned: built["owned"].(*owned.Module)}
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
	emitted := map[string]bool{event.Kind(api.EventUnitState).Source(): true, "daemon": true}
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
			// the operation table exports the web confirmation tier: every
			// write an account can send has one, nothing else does
			if c := api.Ops[d.Op].Confirm; (d.Effect.Write() && d.Class != access.LinkOnly) != (c != api.ConfirmNone) || c.String() == "invalid" {
				problems = append(problems, "confirmation tier "+c.String()+" does not fit effect "+d.Effect.String()+" and class "+d.Class.String()+": "+string(d.Op))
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

// notices hands the daemon's notifications to the CTL service: each draft
// is a "notify" event the CTL service reads (event_cursor) into its inbox.
type notices struct{ pub event.Publisher }

func (n notices) Notify(ctx context.Context, d dn.Draft) {
	b, err := json.Marshal(d)
	if err != nil {
		return
	}
	n.pub.Publish(ctx, api.EventNotifyDraft, d.Topic, string(b))
}

// protected lists the units no plan may touch (empty names dropped).
// gatewayUnit is the gateway's unit ("" when none is configured).
func gatewayUnit(g *machine.Gateway) string {
	if g == nil {
		return ""
	}
	return g.Unit
}

// gatewayGroup is the gateway's group ("" when none is configured).
func gatewayGroup(g *machine.Gateway) string {
	if g == nil {
		return ""
	}
	return g.Group
}

// watched adds the gateway's unit ("" none) to the registered services'
// units: the CTL service places the gateway's certificates again when it
// starts a new process (control/app/gateway).
func watched(units func(context.Context) ([]string, error), gateway string) func(context.Context) ([]string, error) {
	return func(ctx context.Context) ([]string, error) {
		list, err := units(ctx)
		if err != nil || gateway == "" {
			return list, err
		}
		out := append([]string{gateway}, list...)
		sort.Strings(out)
		return out, nil
	}
}

func protected(units ...string) []string {
	var out []string
	for _, u := range units {
		if u != "" {
			out = append(out, u)
		}
	}
	return out
}

// certAuthority and remoteCerts hand the link CA to its users as an
// interface, nil when there is none.
func certAuthority(ca *linkca.CA) plan.CertAuthority {
	if ca == nil {
		return nil
	}
	return ca
}

func remoteCerts(ca *linkca.CA) system.RemoteCerts {
	if ca == nil {
		return nil
	}
	return ca
}
