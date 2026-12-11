// Package core composes the application (L4.3). It is the only app package
// that knows every module: it builds them, joins them through small
// function values, and owns the Dispatcher — the single path from a
// request to a handler (decode → load resource → policy.Evaluate once →
// handler → audit) — and the Scheduler of background loops.
package core

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/auditlog"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/keys"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/secret"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/sshd"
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
	Dispatcher *Dispatcher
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
	events := &system.Events{Store: d.Store, Now: d.Now, Log: d.Log}
	env := kit.Env{Layout: d.Layout, OpsUser: d.OpsUser, OpsGroup: d.OpsGroup, Now: d.Now, Events: events, CredExec: d.CredExec}
	note := &notify.Module{Env: env, Store: d.Store, Channels: d.Channels, Log: d.Log,
		Members: func(g string) ([]string, error) {
			gr, err := d.Accounts.Group(g)
			return gr.Members, err
		}}
	env.Notifier = note
	j := &journal.Journal{Store: d.Store, Files: d.Files, BackupRoot: d.Layout.OpBackups(), Now: d.Now,
		Effects: &journal.Undoer{Backends: d.Backends, Files: d.Files, Accounts: d.Accounts, Dropped: d.Dropped}}

	ident := &identity.Module{Env: env, Store: d.Store, Accounts: d.Accounts, Journal: j, Delegable: policy.Delegable, Unread: note.Unread}
	audit := &auditlog.Module{Store: d.Store, Anchor: d.Anchor, Log: d.Log}
	rec := &reconcile.Module{Env: env, Store: d.Store, Journal: j, Backends: d.Backends,
		Accounts: d.Accounts, Procs: d.Procs, Containers: d.Containers, Log: d.Log}
	// Every event except reconcile's own asks for a pass: unit signals
	// (unit.*), desired-state and lifecycle changes (service.*).
	events.OnPublish = func(kind string) {
		if !strings.HasPrefix(kind, "reconcile.") {
			rec.Trigger()
		}
	}
	svc := &service.Module{Env: env, Store: d.Store, Journal: j, Backends: d.Backends, Files: d.Files,
		Accounts: d.Accounts, Dropped: d.Dropped, Ports: d.Ports, Drift: rec.DriftFields,
		HostUnits: func(ctx context.Context) ([]port.UnitListEntry, error) { return d.Units.List(ctx, "*.service") }}
	sec := &secret.Module{Env: env, Store: d.Store, Journal: j, Creds: d.Creds, Files: d.Files, Services: svc}
	svc.Secrets = sec
	key := &keys.Module{Env: env, Store: d.Store, Journal: j, Accounts: d.Accounts, Dropped: d.Dropped, Files: d.Files, KeyGen: d.KeyGen}
	acc := &account.Module{Env: env, Store: d.Store, Journal: j, Accounts: d.Accounts, Keys: key.Describe}
	ssh := &sshd.Module{Env: env, Journal: j, Sshd: d.Sshd, Files: d.Files, Units: d.Units, Unit: d.SshUnit}
	sys := &system.Module{Env: env, Store: d.Store, Journal: j, Units: d.Units, Files: d.Files, Accounts: d.Accounts,
		Packages: d.Packages, Events: events, AptGet: d.AptGet, Drift: rec.DriftCount}

	mon := &monitor.Module{Env: env, Store: d.Store, Watcher: d.Watcher, Scanner: d.Scanner, Procs: d.Procs,
		Mounts: d.Mounts, Units: d.Units, Log: d.Log}

	disp := &Dispatcher{Store: d.Store, Resolve: ident.Resolve, Lookup: ident.Lookup, Now: d.Now, Log: d.Log}
	mods := []module{ident, audit, svc, sec, key, acc, ssh, sys, rec, mon, note, explainModule{disp}}
	defs, recov, err := tables(mods...)
	if err != nil {
		return nil, err
	}
	disp.defs = defs
	j.Recoverers = recov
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

type module interface{ Defs() []kit.OpDef }

type recovering interface {
	Recoverers() map[string]journal.Recoverer
}

// tables merges the modules' operations and enforces: every API operation
// has exactly one definition and a policy class, and journaled write
// operations (Write and not Local) are exactly those with a recoverer.
func tables(mods ...module) (map[api.Op]kit.OpDef, map[string]journal.Recoverer, error) {
	defs := map[api.Op]kit.OpDef{}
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
