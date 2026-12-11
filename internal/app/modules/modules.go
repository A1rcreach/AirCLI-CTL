// Package modules composes the application modules into one operation
// table. It is the only app package allowed to know every module; modules
// themselves never import each other and are joined here through small
// function values (account ← keys.Describe, service ← reconcile.DriftFields,
// system ← reconcile.DriftCount, events → reconcile.Trigger).
package modules

import (
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/auditlog"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/effects"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/keys"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/sshd"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/system"
	"github.com/A1rcreach/AirCLI-CTL/internal/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
)

// Deps are the ports and settings the modules need.
type Deps struct {
	Layout     layout.Layout
	OpsUser    string
	OpsGroup   string
	Now        func() time.Time
	Log        *slog.Logger
	Store      ports.Store
	Files      ports.Files
	Units      ports.Units
	UnitFiles  ports.UnitFiles
	Accounts   ports.Accounts
	Dropped    ports.Dropped
	KeyGen     ports.KeyGen
	Ports      ports.Ports
	Procs      ports.Processes
	Containers ports.Containers
	Packages   ports.Packages
	Anchor     ports.Anchor
	Sshd       ports.Sshd
	SshUnit    string
	AptGet     string
}

// Set is the composed application.
type Set struct {
	Handlers  kit.Handlers
	Journal   *journal.Journal
	Identity  *identity.Module
	Audit     *auditlog.Module
	Service   *service.Module
	Reconcile *reconcile.Module
	Events    *system.Events
}

// Build wires every module and checks the operation tables agree.
func Build(d Deps) (*Set, error) {
	if d.Now == nil {
		d.Now = time.Now
	}
	events := &system.Events{Store: d.Store, Now: d.Now, Log: d.Log}
	env := kit.Env{Layout: d.Layout, OpsUser: d.OpsUser, OpsGroup: d.OpsGroup, Now: d.Now, Events: events}
	j := &journal.Journal{Store: d.Store, Files: d.Files, BackupRoot: d.Layout.OpBackups(), Now: d.Now,
		Effects: &effects.Effects{Units: d.Units, Files: d.Files, Accounts: d.Accounts, Dropped: d.Dropped}}

	ident := &identity.Module{Store: d.Store, Accounts: d.Accounts, Journal: j}
	audit := &auditlog.Module{Store: d.Store, Anchor: d.Anchor, Log: d.Log}
	rec := &reconcile.Module{Env: env, Store: d.Store, Journal: j, Units: d.Units, UnitFiles: d.UnitFiles,
		Accounts: d.Accounts, Procs: d.Procs, Containers: d.Containers, Log: d.Log}
	// Every event except reconcile's own asks for a pass: unit signals
	// (unit.*), desired-state and lifecycle changes (service.*).
	events.OnPublish = func(kind string) {
		if !strings.HasPrefix(kind, "reconcile.") {
			rec.Trigger()
		}
	}
	svc := &service.Module{Env: env, Store: d.Store, Journal: j, Units: d.Units, UnitFiles: d.UnitFiles, Files: d.Files,
		Accounts: d.Accounts, Dropped: d.Dropped, Ports: d.Ports, Drift: rec.DriftFields}
	key := &keys.Module{Env: env, Store: d.Store, Journal: j, Accounts: d.Accounts, Dropped: d.Dropped, Files: d.Files, KeyGen: d.KeyGen}
	acc := &account.Module{Env: env, Store: d.Store, Journal: j, Accounts: d.Accounts, Keys: key.Describe}
	ssh := &sshd.Module{Env: env, Journal: j, Sshd: d.Sshd, Files: d.Files, Units: d.Units, Unit: d.SshUnit}
	sys := &system.Module{Env: env, Store: d.Store, Journal: j, Units: d.Units, Files: d.Files, Accounts: d.Accounts,
		Packages: d.Packages, Events: events, AptGet: d.AptGet, Drift: rec.DriftCount}

	h, recov, err := Tables(ident, audit, svc, key, acc, ssh, sys, rec)
	if err != nil {
		return nil, err
	}
	j.Recoverers = recov
	return &Set{Handlers: h, Journal: j, Identity: ident, Audit: audit, Service: svc, Reconcile: rec, Events: events}, nil
}

type module interface{ Handlers() kit.Handlers }

type recovering interface {
	Recoverers() map[string]journal.Recoverer
}

// Tables merges the modules' tables and enforces: every operation has a
// handler and an authorization rule, and write operations are exactly the
// operations with a recoverer.
func Tables(mods ...module) (kit.Handlers, map[string]journal.Recoverer, error) {
	var hs []kit.Handlers
	rec := map[string]journal.Recoverer{}
	for _, m := range mods {
		hs = append(hs, m.Handlers())
		if r, ok := m.(recovering); ok {
			for k, v := range r.Recoverers() {
				if _, dup := rec[k]; dup {
					return nil, nil, fmt.Errorf("duplicate recoverer %s", k)
				}
				rec[k] = v
			}
		}
	}
	h := kit.Merge(hs...)
	set := map[api.Op]bool{}
	for op := range h {
		set[op] = true
	}
	if err := authz.SelfCheck(set); err != nil {
		return nil, nil, err
	}
	for op, spec := range api.Ops {
		_, ok := rec[string(op)]
		if spec.Write != ok {
			return nil, nil, fmt.Errorf("operation %s: write=%v but recoverer=%v", op, spec.Write, ok)
		}
	}
	return h, rec, nil
}
