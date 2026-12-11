// Package wiring is the composition root (L4.4). It is the only app package
// that knows every module: it builds them, joins them through small
// function values, hands the operation table to the Dispatcher
// (app/dispatch) and owns the Scheduler of background loops.
package wiring

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/secret"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/sshd"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/sshkey"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/system"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Deps are the ports and settings the application needs.
type Deps struct {
	Layout     layout.Layout
	OpsUser    string
	OpsGroup   string
	Now        func() time.Time
	Log        *slog.Logger
	Store      port.Store
	Files      port.Files
	Units      port.Units // sshd, system and the unit-event watcher
	Backends   port.Backends
	Accounts   port.Accounts
	Dropped    port.Dropped
	KeyGen     port.KeyGen
	Ports      port.Ports
	Procs      port.Processes
	Containers port.Containers
	Mounts     port.ContainerMounts
	Watcher    port.TreeWatcher
	Scanner    port.TreeScanner
	// Channels are the enabled notification channels beyond the inbox.
	Channels []port.NotifyChannel
	Packages port.Packages
	Anchor   port.Anchor
	Sshd     port.Sshd
	SshUnit  string
	AptGet   string
	Creds    port.Creds
	// CredExec is the stable airctl path units use as the credential
	// launcher (/usr/local/bin/airctl).
	CredExec string
}

// App is the composed application.
type App struct {
	Dispatcher *dispatch.Dispatcher
	Scheduler  *Scheduler
	Journal    *journal.Journal
}

// Build wires every module and checks that the operation, policy and
// recoverer tables agree.
func Build(d Deps) (*App, error) {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	events := event.NewBus(scope(d.Store, func(tx port.Tx) port.EventRepo { return tx }), d.Now, d.Log)
	env := module.Env{Layout: d.Layout, OpsUser: d.OpsUser, OpsGroup: d.OpsGroup, Now: d.Now, Events: events, CredExec: d.CredExec}
	note := &notify.Module{Env: env, Store: d.Store, Channels: d.Channels, Log: d.Log,
		Members: func(g string) ([]string, error) {
			gr, err := d.Accounts.Group(g)
			return gr.Members, err
		}}
	env.Notifier = note
	j := journal.New(d.Store, d.Files, d.Layout.OpBackups(), d.Now)

	ident := &identity.Module{Env: env, Store: d.Store, Accounts: d.Accounts, Journal: j, Delegable: policy.Delegable, Unread: note.Unread}
	audit := &audit.Module{Store: d.Store, Anchor: d.Anchor, Log: d.Log}
	rec := &reconcile.Module{Env: env, Store: d.Store, Journal: j, Backends: d.Backends,
		Accounts: d.Accounts, Procs: d.Procs, Containers: d.Containers, Log: d.Log}
	// Every event except reconcile's own asks for a pass: unit signals
	// (unit.*), desired-state and lifecycle changes (service.*).
	events.Subscribe(event.Except("reconcile"), func(context.Context, event.Event) { rec.Trigger() })
	svc := &service.Module{Env: env, Store: d.Store, Journal: j, Backends: d.Backends, Files: d.Files,
		Accounts: d.Accounts, Dropped: d.Dropped, Ports: d.Ports, Drift: rec.DriftFields,
		HostUnits: func(ctx context.Context) ([]port.UnitListEntry, error) { return d.Units.List(ctx, "*.service") }}
	sec := &secret.Module{Env: env, Store: d.Store, Journal: j, Creds: d.Creds, Files: d.Files, Services: svc}
	svc.Secrets = sec
	key := &sshkey.Module{Env: env, Store: d.Store, Journal: j, Accounts: d.Accounts, Dropped: d.Dropped, Files: d.Files, KeyGen: d.KeyGen}
	acc := &account.Module{Env: env, Store: d.Store, Journal: j, Accounts: d.Accounts, Keys: key.Describe}
	ssh := &sshd.Module{Env: env, Journal: j, Sshd: d.Sshd, Files: d.Files, Units: d.Units, Unit: d.SshUnit}
	sys := &system.Module{Env: env, Store: d.Store, Journal: j, Units: d.Units, Files: d.Files, Accounts: d.Accounts,
		Packages: d.Packages, Log: events, AptGet: d.AptGet, Drift: rec.DriftCount}

	mon := &monitor.Module{Env: env, Store: d.Store, Watcher: d.Watcher, Scanner: d.Scanner, Procs: d.Procs,
		Mounts: d.Mounts, Units: d.Units, Log: d.Log}

	disp := &dispatch.Dispatcher{Store: d.Store, Resolve: ident.Resolve, Lookup: ident.Lookup, Now: d.Now, Log: d.Log}
	mods := []opsProvider{ident, audit, svc, sec, key, acc, ssh, sys, rec, mon, note, disp.Explain()}
	defs, recov, err := tables(mods...)
	if err != nil {
		return nil, err
	}
	disp.SetOps(defs)
	for typ, r := range recov {
		j.Recoverer(typ, r)
	}
	for _, m := range mods {
		if c, ok := m.(compensating); ok {
			c.RegisterCompensators(j)
		}
	}
	// The reconciler asks for corrections like any caller: through the
	// dispatcher, as an internal subject, decided by policy.
	rec.Correct = func(ctx context.Context, name string, actions []string) error {
		_, err := disp.Internal(ctx, access.Internal("reconciler"), api.OpReconcileCorrect,
			&api.ReconcileCorrectParams{Name: name, Actions: actions})
		return err
	}
	sched := &Scheduler{Log: d.Log, Journal: j, Events: events, Audit: audit, Units: d.Units,
		Watched: svc.WatchedUnits, Reconcile: rec, Monitor: mon, Notify: note, Notifier: note, Sweeps: []func(context.Context) error{sec.Sweep, key.Sweep, svc.CheckStored}}
	return &App{Dispatcher: disp, Scheduler: sched, Journal: j}, nil
}

type opsProvider interface{ Defs() []module.OpDef }

// compensating modules record undo steps of their own kinds.
type compensating interface{ RegisterCompensators(*journal.Journal) }

type recovering interface {
	Recoverers() map[string]journal.Recoverer
}

// tables merges the modules' operations and enforces: every API operation
// has exactly one definition and a policy class, and journaled write
// operations (Write and not Local) are exactly those with a recoverer.
func tables(mods ...opsProvider) (map[api.Op]module.OpDef, map[string]journal.Recoverer, error) {
	defs := map[api.Op]module.OpDef{}
	rec := map[string]journal.Recoverer{}
	var problems []string
	for _, m := range mods {
		for _, d := range m.Defs() {
			if _, dup := defs[d.Op]; dup {
				problems = append(problems, "duplicate definition: "+string(d.Op))
			}
			if d.Resource == nil || d.Handler == nil {
				problems = append(problems, "incomplete definition: "+string(d.Op))
			}
			defs[d.Op] = d
		}
		if r, ok := m.(recovering); ok {
			for k, v := range r.Recoverers() {
				if _, dup := rec[k]; dup {
					problems = append(problems, "duplicate recoverer: "+k)
				}
				rec[k] = v
			}
		}
	}
	for op := range api.Ops {
		if _, ok := defs[op]; !ok {
			problems = append(problems, "no definition: "+string(op))
		}
	}
	for op := range defs {
		if _, ok := api.Ops[op]; !ok {
			problems = append(problems, "definition for unknown op: "+string(op))
		}
	}
	for op, spec := range api.Ops {
		if _, ok := rec[string(op)]; (spec.Write && !spec.Local) != ok {
			problems = append(problems, fmt.Sprintf("%s: write=%v but recoverer=%v", op, spec.Write, ok))
		}
	}
	if err := policy.SelfCheck(); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return nil, nil, fmt.Errorf("operation tables disagree: %s", strings.Join(problems, "; "))
	}
	return defs, rec, nil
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
