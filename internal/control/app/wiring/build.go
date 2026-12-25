package wiring

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/contract"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/cert"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/discovery"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/events"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/feed"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/jit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/monitor"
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
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/sso"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/telemetry"
	dgw "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	djit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/jit"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	dnotify "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	ds "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/outbox"
)

type policyGrantAuthorizer struct{ pdp *authz.PDP }

func (a policyGrantAuthorizer) AuthorizeGrantInTx(ctx context.Context, r policy.Repo, caller module.Caller, rules []dpol.Rule, targetWindow dpol.Window, metas map[string]api.OpMeta) error {
	return a.pdp.AuthorizeGrantInTx(ctx, r, caller, rules, targetWindow, metas)
}

type telemetrySinkBundle struct {
	ingest    node.TelemetrySink
	reconcile func(ctx context.Context, fromNodeID, toNodeID string)
}

type nodeDirReader interface {
	NodeDisplayName(ctx context.Context, nodeID string) string
	LocalTelemetryTarget(ctx context.Context) (nodeID string, active bool, err error)
	IsSpokeMode(ctx context.Context) bool
}

type notifyForwardSourceAdapter struct {
	mod *notify.Module
}

func (a notifyForwardSourceAdapter) FlushToHub(ctx context.Context, peer node.SessionPeer) error {
	return a.mod.FlushToHub(ctx, peer)
}

type restoreConfirmSlot struct {
	target *node.Module
}

func (s *restoreConfirmSlot) ReportRestoreConfirm(ctx context.Context, jobID, svc, archive, contentSHA string, ok bool, errMsg string) error {
	if s.target == nil {
		return nil
	}
	return s.target.ReportRestoreConfirm(ctx, jobID, svc, archive, contentSHA, ok, errMsg)
}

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
	Store           port.Store
	Clock           clock.Clock
	IDs             ids.IDs
	Passwords       port.Passwords
	LoginDecoy      string
	Sealer          port.Sealer
	KeyGen          port.SigningKeys
	ACME            port.ACME
	ACMEDirectory   string
	ACMEContact     []string
	Hosts           port.Directory
	Daemon          Daemon
	ChannelSenders  map[dnotify.ChannelKind]port.ChannelSender
	Log             *slog.Logger
	ServiceUID      uint32
	Sessions        identity.Sessions
	OIDCIssuer      string
	CTL             api.ControlSettings
	Console         dgw.Console
	Gateway         port.Gateway
	GatewayProcess  port.GatewayProcess
	RunHostMetrics  func(ctx context.Context, interval time.Duration, emit func(raw []byte) error) error
	SampleTop       func(ctx context.Context, limit int) (api.NodeTelemetryTopResult, error)
	BackupBlobs     port.BlobStoreFactory
	BackupCodec     port.BackupCodec
	RecoveryCodec   port.RecoveryKeyCodec
	HubSnapshotter  port.HubSnapshotter
	MasterKeyReader port.MasterKeySnapshotReader
	BackupTempDir   string
}

// App is the assembled control plane.
type App struct {
	Dispatcher   *dispatch.Dispatcher
	Identity     *identity.Module
	Policy       *policy.Module
	Notify       *notify.Module
	Feed         *feed.Reader
	Reconcile    *reconcile.Module
	Gateway      *gateway.Module
	Audit        *audit.Log
	Planner      *machine.Planner
	Challenges   *cert.Challenges
	Cert         *cert.Module
	Redeliveries *service.Module
	Discovery    *discovery.Module
	Monitor      *monitor.Module
	Node         *node.Module
	SSO          *sso.Module
	Telemetry    *telemetry.Hub
	JIT          *jit.Module
	Backup       *backup.Module
	Outbox       *outbox.Relay
	link         machine.Link
	finish       map[string]module.Finisher
	log          *slog.Logger
}

func (a *App) Head(ctx context.Context) (int64, error) { return a.Audit.Head(ctx) }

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

// Build assembles the control plane via contract-driven Kahn topological sorting.
func Build(d Deps) (*App, error) {
	return assemble(d, true)
}

func controlPartsWith(d Deps, metas *opMetas, challenges *cert.Challenges, planner *machine.Planner, disp *dispatch.Dispatcher, ctlOutbox *outbox.Relay) []part {
	env := module.Env{Clock: d.Clock, IDs: d.IDs}
	// Late-binding hook slot breaks the single runtime callback edge
	// (service restore confirm -> node.Module) while keeping construction a strict DAG.
	confirmSlot := &restoreConfirmSlot{}

	return []part{
		{
			contract: module.Contract{
				Name:     "control.adapters",
				Provides: []string{"control.store", "clock", "ids", "machine.link", "host.capabilities.runtime", "host.directory", "passwords", "sealer", "signing.keys", "notify.senders", "gateway.adapter", "acme.client", "host.metrics.stream"},
			},
			build: func(r *registry) any {
				r.provide("control.store", d.Store)
				r.provide("clock", d.Clock)
				r.provide("ids", d.IDs)
				r.provide("machine.link", d.Daemon)
				hostCaps := module.RuntimeListCapabilitySource{}
				if d.Daemon != nil {
					daemon := d.Daemon
					hostCaps.List = daemon.Runtimes
				}
				r.provide("host.capabilities.runtime", module.HostCapabilityProber(hostCaps))
				r.provide("host.directory", d.Hosts)
				r.provide("passwords", d.Passwords)
				r.provide("sealer", d.Sealer)
				r.provide("signing.keys", d.KeyGen)
				r.provide("notify.senders", d.ChannelSenders)
				r.provide("gateway.adapter", d.Gateway)
				r.provide("acme.client", d.ACME)
				r.provide("host.metrics.stream", d.RunHostMetrics)
				return nil
			},
		},
		{
			contract: module.Contract{
				Name:     "identity.directory",
				Owns:     []string{"identity.accounts", "identity.groups", "identity.account-attrs"},
				Provides: []string{"identity.accounts.read", "identity.host-binding"},
				Requires: []string{"control.store"},
			},
			build: func(r *registry) any {
				st := need[port.Store](r, "control.store")
				dir := &identity.Module{Env: env, Store: View(st, func(tx port.Tx) identity.Repo { return tx }), ServiceUID: d.ServiceUID, Hosts: d.Hosts}
				r.provide("identity.accounts.read", dir)
				r.provide("identity.host-binding", dir)
				return dir
			},
		},
		{
			contract: module.Contract{
				Name:     "notification.store",
				Owns:     []string{"notification.records", "notification.reads", "notification.events", "notification.deliveries"},
				Provides: []string{"notification.repository"},
				Requires: []string{"control.store"},
			},
			build: func(r *registry) any {
				return View(need[port.Store](r, "control.store"), func(tx port.Tx) notify.Repo { return tx })
			},
		},
		{
			contract: module.Contract{
				Name:     "notification.inbox",
				Provides: []string{"notification.unread"},
				Requires: []string{"notification.repository"},
			},
			build: func(r *registry) any {
				return &notify.Inbox{Store: need[port.UnitOfWork[notify.Repo]](r, "notification.repository")}
			},
		},
		{
			contract: module.Contract{
				Name:     "secret.metadata",
				Owns:     []string{"secret.metadata-records"},
				Provides: []string{"secret.metadata"},
				Requires: []string{"control.store"},
			},
			build: func(r *registry) any {
				return View(need[port.Store](r, "control.store"), func(tx port.Tx) port.SecretRepo { return tx })
			},
		},
		{
			contract: module.Contract{
				Name:     "cert.metadata",
				Owns:     []string{"cert.site-records"},
				Provides: []string{"cert.metadata"},
				Requires: []string{"control.store"},
			},
			build: func(r *registry) any {
				return View(need[port.Store](r, "control.store"), func(tx port.Tx) port.CertRepo { return tx })
			},
		},
		{
			contract: module.Contract{
				Name:     "system.events",
				Owns:     []string{"event.stream"},
				Provides: []string{"events.publisher"},
				Requires: []string{"control.store", "clock"},
			},
			build: func(r *registry) any {
				return &events.Log{
					Store: View(need[port.Store](r, "control.store"), func(tx port.Tx) port.EventRepo { return tx }),
					Clock: need[clock.Clock](r, "clock"),
					Log:   d.Log,
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "authz",
				Provides: []string{"policy.pdp"},
				Requires: []string{"control.store", "clock"},
			},
			build: func(r *registry) any {
				return &authz.PDP{
					Store: View(need[port.Store](r, "control.store"), func(tx port.Tx) authz.Repo { return tx }),
					Clock: need[clock.Clock](r, "clock"),
					Metas: metas,
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "policy.directory",
				Provides: []string{"policy.members", "policy.assignments"},
				Requires: []string{"control.store", "identity.accounts.read"},
			},
			build: func(r *registry) any {
				st := need[port.Store](r, "control.store")
				view := &policy.Module{Env: env, Store: View(st, func(tx port.Tx) policy.Repo { return tx }), Metas: metas, Engine: authz.RuleBook{}}
				r.provide("policy.members", view)
				r.provide("policy.assignments", view)
				return view
			},
		},
		{
			contract: module.Contract{
				Name:     "setting",
				Owns:     []string{"settings.values", "settings.account-values", "settings.policies"},
				Provides: []string{"setting.values"},
				Requires: []string{"control.store", "machine.link"},
			},
			build: func(r *registry) any {
				return &setting.Module{
					Env:    env,
					Store:  View(need[port.Store](r, "control.store"), func(tx port.Tx) setting.Repo { return tx }),
					CTL:    d.CTL,
					Daemon: d.Daemon,
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "identity",
				Owns:     []string{"identity.sessions", "identity.api-tokens"},
				Provides: []string{"identity.operations"},
				Requires: []string{"control.store", "clock", "ids", "host.directory", "passwords", "sealer", "identity.accounts.read", "notification.unread", "policy.pdp", "policy.assignments", "setting.values"},
			},
			build: func(r *registry) any {
				az := need[*authz.PDP](r, "policy.pdp")
				assignments := need[*policy.Module](r, "policy.assignments")
				return &identity.Module{
					Env:         env,
					Store:       View(need[port.Store](r, "control.store"), func(tx port.Tx) identity.Repo { return tx }),
					Hosts:       need[port.Directory](r, "host.directory"),
					Passwords:   need[port.Passwords](r, "passwords"),
					Decoy:       d.LoginDecoy,
					Inbox:       need[*notify.Inbox](r, "notification.unread"),
					Summary:     az.Summary,
					Assignments: assignments.Assignments,
					Values:      need[*setting.Module](r, "setting.values"),
					Sessions:    d.Sessions,
					ServiceUID:  d.ServiceUID,
					Sealer:      need[port.Sealer](r, "sealer"),
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "sso",
				Owns:     []string{"sso.accounts", "sso.sessions", "sso.keys", "sso.oidc"},
				Provides: []string{"sso.operations", "sso.ticket-keys"},
				Requires: []string{"control.store", "clock", "ids", "passwords", "sealer", "signing.keys", "setting.values"},
			},
			build: func(r *registry) any {
				m := &sso.Module{
					Env:       env,
					Store:     View(need[port.Store](r, "control.store"), func(tx port.Tx) sso.Repo { return tx }),
					Passwords: need[port.Passwords](r, "passwords"),
					Sealer:    need[port.Sealer](r, "sealer"),
					KeyGen:    need[port.SigningKeys](r, "signing.keys"),
					Issuer:    d.OIDCIssuer,
					Decoy:     d.LoginDecoy,
					Values:    need[*setting.Module](r, "setting.values"),
				}
				r.provide("sso.operations", m)
				r.provide("sso.ticket-keys", m)
				return m
			},
		},
		{
			contract: module.Contract{
				Name:     "notify",
				Provides: []string{"notifications.send", "notifications.forward", "notifications.forward.source"},
				Requires: []string{"notification.repository", "sealer", "policy.members", "notify.senders", "policy.pdp", "node.directory.read", "clock", "ids"},
			},
			build: func(r *registry) any {
				az := need[*authz.PDP](r, "policy.pdp")
				dir := need[nodeDirReader](r, "node.directory.read")
				m := &notify.Module{
					Env:         env,
					Store:       need[port.UnitOfWork[notify.Repo]](r, "notification.repository"),
					Outbox:      ctlOutbox,
					Sealer:      need[port.Sealer](r, "sealer"),
					Members:     need[*policy.Module](r, "policy.members"),
					Summary:     az.Summary,
					Senders:     need[map[dnotify.ChannelKind]port.ChannelSender](r, "notify.senders"),
					IsSpokeMode: dir.IsSpokeMode,
					Log:         d.Log,
				}
				r.provide("notifications.send", m)
				r.provide("notifications.forward", node.NotifyForwardReceiver(m))
				r.provide("notifications.forward.source", node.NotifyForwardSource(notifyForwardSourceAdapter{mod: m}))
				return m
			},
		},
		{
			contract: module.Contract{
				Name:     "policy",
				Owns:     []string{"access.roles", "access.role-versions", "access.grants", "access.template-notices"},
				Provides: []string{"policy.roles"},
				Requires: []string{"control.store", "clock", "ids", "identity.accounts.read", "policy.pdp", "notifications.send", "events.publisher"},
			},
			build: func(r *registry) any {
				az := need[*authz.PDP](r, "policy.pdp")
				return &policy.Module{
					Env:      env,
					Store:    View(need[port.Store](r, "control.store"), func(tx port.Tx) policy.Repo { return tx }),
					Metas:    metas,
					Authz:    policyGrantAuthorizer{az},
					Engine:   authz.RuleBook{},
					Notifier: need[*notify.Module](r, "notifications.send"),
					Events:   need[*events.Log](r, "events.publisher"),
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "audit.authz",
				Owns:     []string{"audit.chain"},
				Provides: []string{"audit.records"},
				Requires: []string{"control.store", "clock"},
			},
			build: func(r *registry) any {
				return &audit.Log{
					Store: View(need[port.Store](r, "control.store"), AuditRepo),
					Clock: need[clock.Clock](r, "clock"),
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "service.inventory",
				Owns:     []string{"service.records"},
				Provides: []string{"service.records", "service.inventory.read", "service.inventory.view"},
				Requires: []string{"control.store", "machine.link"},
			},
			build: func(r *registry) any {
				st := need[port.Store](r, "control.store")
				repo := View(st, func(tx port.Tx) service.Repo { return tx })
				invMod := &service.Module{Env: env, Store: repo, Machine: d.Daemon}
				r.provide("service.records", repo)
				r.provide("service.inventory.read", node.ServiceListInventory{List: invMod.ServiceList})
				r.provide("service.inventory.view", invMod)
				return invMod
			},
		},
		{
			contract: module.Contract{
				Name:     "node.directory",
				Provides: []string{"node.directory.read", "node.restore.confirm"},
				Requires: []string{"control.store", "sealer"},
			},
			build: func(r *registry) any {
				st := need[port.Store](r, "control.store")
				dirMod := &node.Module{Env: env, Store: View(st, func(tx port.Tx) port.NodeRepo { return tx }), Sealer: need[port.Sealer](r, "sealer")}
				r.provide("node.directory.read", dirMod)
				r.provide("node.restore.confirm", confirmSlot)
				return dirMod
			},
		},
		{
			contract: module.Contract{
				Name:     "monitor",
				Owns:     []string{"service.monitor.findings"},
				Provides: []string{"service.monitor.findings"},
				Requires: []string{"control.store", "clock", "machine.link", "notifications.send", "events.publisher", "setting.values", "service.inventory.view"},
			},
			build: func(r *registry) any {
				return monitor.New(&monitor.Module{
					Env:       env,
					Store:     View(need[port.Store](r, "control.store"), func(tx port.Tx) monitor.Repo { return tx }),
					Outbox:    ctlOutbox,
					Notifier:  need[*notify.Module](r, "notifications.send"),
					Events:    need[*events.Log](r, "events.publisher"),
					Values:    need[*setting.Module](r, "setting.values"),
					Services:  need[*service.Module](r, "service.inventory.view"),
					Collector: d.Daemon,
				})
			},
		},
		{
			contract: module.Contract{
				Name:     "reconcile",
				Owns:     []string{"reconcile.drift"},
				Provides: []string{"reconcile.run"},
				Requires: []string{"control.store", "clock", "machine.link", "notifications.send", "events.publisher", "setting.values", "service.inventory.view"},
			},
			build: func(r *registry) any {
				inv := need[*service.Module](r, "service.inventory.view")
				return &reconcile.Module{
					Env:          env,
					Store:        View(need[port.Store](r, "control.store"), func(tx port.Tx) reconcile.Repo { return tx }),
					Services:     reconcile.RecordServices{Records: inv},
					Machine:      d.Daemon,
					Planner:      planner,
					Requests:     disp,
					Notifier:     need[*notify.Module](r, "notifications.send"),
					Events:       need[*events.Log](r, "events.publisher"),
					Values:       need[*setting.Module](r, "setting.values"),
					Log:          d.Log,
					ServiceFacts: inv.ServiceFacts,
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "feed",
				Owns:     []string{"event.cursor"},
				Provides: []string{"events.feed"},
				Requires: []string{"control.store", "clock", "machine.link", "events.publisher", "notifications.send", "reconcile.run", "service.monitor.findings"},
			},
			build: func(r *registry) any {
				handlers := feed.Handlers(
					need[*notify.Module](r, "notifications.send"),
					need[*reconcile.Module](r, "reconcile.run"),
					need[*monitor.Module](r, "service.monitor.findings"),
				)
				return &feed.Reader{
					Source:   d.Daemon,
					Store:    View(need[port.Store](r, "control.store"), func(tx port.Tx) feed.Repo { return tx }),
					Follow:   need[*events.Log](r, "events.publisher"),
					Handlers: handlers,
					Clock:    need[clock.Clock](r, "clock"),
					Log:      d.Log,
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "service",
				Owns:     []string{"service.grants", "service.compose-versions"},
				Provides: []string{"service.redelivery"},
				Requires: []string{"service.records", "node.restore.confirm", "clock", "machine.link", "events.publisher", "notifications.send", "secret.metadata"},
			},
			build: func(r *registry) any {
				m := &service.Module{
					Env:            env,
					Store:          need[port.UnitOfWork[service.Repo]](r, "service.records"),
					Planner:        planner,
					Machine:        d.Daemon,
					Events:         need[*events.Log](r, "events.publisher"),
					Requests:       disp,
					Notifier:       need[*notify.Module](r, "notifications.send"),
					RestoreConfirm: need[service.RestoreConfirmReporter](r, "node.restore.confirm"),
				}
				return m
			},
		},
		{
			contract: module.Contract{
				Name:     "sshkey",
				Owns:     []string{"sshkey.records"},
				Provides: []string{"sshkey.operations"},
				Requires: []string{"control.store", "clock", "machine.link", "events.publisher"},
			},
			build: func(r *registry) any {
				return &sshkey.Module{
					Env:     env,
					Store:   View(need[port.Store](r, "control.store"), func(tx port.Tx) sshkey.Repo { return tx }),
					Planner: planner,
					Machine: d.Daemon,
					Events:  need[*events.Log](r, "events.publisher"),
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "account",
				Provides: []string{"account.operations"},
				Requires: []string{"control.store", "clock", "machine.link", "identity.host-binding", "sshkey.operations", "events.publisher"},
			},
			build: func(r *registry) any {
				return &account.Module{
					Env:     env,
					Store:   View(need[port.Store](r, "control.store"), func(tx port.Tx) account.Repo { return tx }),
					Planner: planner,
					Machine: d.Daemon,
					Events:  need[*events.Log](r, "events.publisher"),
					Unbind:  need[*identity.Module](r, "identity.host-binding"),
					Keys:    need[*sshkey.Module](r, "sshkey.operations"),
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "secret",
				Provides: []string{"secret.operations"},
				Requires: []string{"control.store", "clock", "machine.link", "events.publisher", "notifications.send", "service.redelivery", "secret.metadata"},
			},
			build: func(r *registry) any {
				return &secret.Module{
					Env:       env,
					Store:     View(need[port.Store](r, "control.store"), func(tx port.Tx) secret.Repo { return tx }),
					Planner:   planner,
					Machine:   d.Daemon,
					Events:    need[*events.Log](r, "events.publisher"),
					Notifier:  need[*notify.Module](r, "notifications.send"),
					Redeliver: need[*service.Module](r, "service.redelivery"),
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "access",
				Provides: []string{"access.operations"},
				Requires: []string{"policy.pdp", "identity.operations"},
			},
			build: func(r *registry) any {
				id := need[*identity.Module](r, "identity.operations")
				return &access.Module{Eval: disp, Lookup: id.Lookup}
			},
		},
		{
			contract: module.Contract{
				Name:     "sshd",
				Provides: []string{"sshd.operations"},
				Requires: []string{"control.store", "machine.link", "events.publisher"},
			},
			build: func(r *registry) any {
				return &sshd.Module{
					State:   d.Daemon,
					Planner: planner,
					Events:  need[*events.Log](r, "events.publisher"),
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "telemetry",
				Owns:     []string{"node.telemetry"},
				Provides: []string{"node.telemetry", "node.telemetry.sink", "host.capabilities.telemetry"},
				Requires: []string{"control.store", "clock", "host.metrics.stream", "node.directory.read", "notifications.send"},
			},
			build: func(r *registry) any {
				st := need[port.Store](r, "control.store")
				dir := need[nodeDirReader](r, "node.directory.read")
				note := need[*notify.Module](r, "notifications.send")
				h := telemetry.NewHub(0)
				h.Clock = need[clock.Clock](r, "clock")
				h.Log = d.Log
				if st != nil {
					h.Store = View(st, func(tx port.Tx) port.TelemetryRepo { return tx })
				}
				h.Alert = func(ctx context.Context, ev telemetry.AlertEvent) {
					sev := dnotify.Severity(ev.Severity)
					switch sev {
					case dnotify.Info, dnotify.Warn, dnotify.Error, dnotify.Critical:
					default:
						sev = dnotify.Warn
					}
					state := dnotify.StateFiring
					if ev.State == "resolved" {
						state = dnotify.StateResolved
					}
					subject := dir.NodeDisplayName(ctx, ev.NodeID)
					var kv []string
					for k, v := range ev.Args {
						val := fmt.Sprint(v)
						if k == "node" && val == ev.NodeID {
							val = subject
						}
						kv = append(kv, k, val)
					}
					_ = note.Emit(ctx, dnotify.AlertSignal{
						Origin:      dnotify.OriginLocal,
						NodeID:      ev.NodeID,
						Topic:       ev.Topic,
						Severity:    sev,
						State:       state,
						Fingerprint: ev.Fingerprint,
						DedupeKey:   ev.Fingerprint,
						Subject:     subject,
						Title:       dnotify.T(ev.Key+".title", kv...),
						Body:        dnotify.T(ev.Key+".body", kv...),
						Audience:    dnotify.Audience{Kind: dnotify.Admins},
						Labels:      map[string]string{"node_id": ev.NodeID, "topic": ev.Topic, "severity": string(sev)},
					})
				}
				h.RunLocal = need[func(context.Context, time.Duration, func([]byte) error) error](r, "host.metrics.stream")
				h.SampleTop = d.SampleTop
				h.LocalIdentity = func(ctx context.Context) (telemetry.LocalTarget, error) {
					id, active, err := dir.LocalTelemetryTarget(ctx)
					if err != nil {
						return telemetry.LocalTarget{}, err
					}
					return telemetry.LocalTarget{NodeID: id, Active: active}, nil
				}
				r.provide("node.telemetry", h)
				r.provide("node.telemetry.sink", telemetrySinkBundle{ingest: h.Ingest, reconcile: h.ReconcileLocal})
				r.provide("host.capabilities.telemetry", module.HostCapabilityProber(h))
				return h
			},
		},
		{
			contract: module.Contract{
				Name:     "host.capabilities",
				Provides: []string{"host.capabilities.read"},
				Requires: []string{"host.capabilities.runtime", "host.capabilities.telemetry"},
			},
			build: func(r *registry) any {
				src := module.CompositeHostCapabilitySource{
					Probers: []module.HostCapabilityProber{
						need[module.HostCapabilityProber](r, "host.capabilities.runtime"),
						need[module.HostCapabilityProber](r, "host.capabilities.telemetry"),
					},
				}
				r.provide("host.capabilities.read", module.HostCapabilitySource(src))
				return src
			},
		},
		{
			contract: module.Contract{
				Name:     "jit",
				Owns:     []string{"jit.grants"},
				Provides: []string{"jit.operations"},
				Requires: []string{"control.store", "clock", "ids", "machine.link", "node.directory.read"},
			},
			build: func(r *registry) any {
				dir := need[nodeDirReader](r, "node.directory.read")
				st := need[port.Store](r, "control.store")
				live := &jit.LiveSessions{}
				clk := need[clock.Clock](r, "clock")
				return &jit.Module{
					Env:         env,
					Store:       View(st, func(tx port.Tx) jit.Repo { return tx }),
					RequireNode: need[*node.Module](r, "node.directory.read").RequireKnownNode,
					Live:        live,
					BindingAlive: func(ctx context.Context, b djit.Binding) (bool, error) {
						switch b.Kind {
						case djit.BindingLogin:
							var sess port.Session
							err := st.Read(ctx, func(tx port.Tx) error {
								var e error
								sess, e = tx.SessionByID(b.ID)
								return e
							})
							if err != nil {
								if fault.KindOf(err) == fault.NotFound {
									return false, nil
								}
								return false, err
							}
							return sess.ExpiresAt > clk.Now().Unix(), nil
						case djit.BindingToken:
							var tok port.APIToken
							err := st.Read(ctx, func(tx port.Tx) error {
								var e error
								tok, e = tx.APITokenByID(b.ID)
								return e
							})
							if err != nil {
								if fault.KindOf(err) == fault.NotFound {
									return false, nil
								}
								return false, err
							}
							if tok.RevokedAt > 0 {
								return false, nil
							}
							if tok.ExpiresAt > 0 && tok.ExpiresAt <= clk.Now().Unix() {
								return false, nil
							}
							return true, nil
						default:
							return false, nil
						}
					},
					AccountActive: func(ctx context.Context, account string) (bool, error) {
						if account == "root" {
							return true, nil
						}
						var a port.Account
						var ok bool
						err := st.Read(ctx, func(tx port.Tx) error {
							var e error
							a, ok, e = tx.Account(account)
							return e
						})
						if err != nil {
							return false, err
						}
						return ok && !a.Disabled, nil
					},
					Escalator: &jit.PlanEscalator{
						Link:  need[machine.Link](r, "machine.link"),
						Clock: clk,
						IDs:   need[ids.IDs](r, "ids"),
						IsLocal: func(nodeID string) bool {
							if nodeID == "" || nodeID == dn.LocalNodeID {
								return true
							}
							localID, active, err := dir.LocalTelemetryTarget(context.Background())
							return err == nil && active && nodeID == localID
						},
					},
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "runtime",
				Provides: []string{"runtime.operations"},
				Requires: []string{"control.store", "machine.link", "secret.metadata", "events.publisher"},
			},
			build: func(r *registry) any {
				return &runtimes.Module{
					Machine: d.Daemon,
					Ext:     d.Daemon,
					Secrets: need[port.UnitOfWork[port.SecretRepo]](r, "secret.metadata"),
					Planner: planner,
					Events:  need[*events.Log](r, "events.publisher"),
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "gateway",
				Owns:     []string{"gateway.sites", "gateway.applied-state"},
				Provides: []string{"gateway.operations", "gateway.changed"},
				Requires: []string{"control.store", "clock", "machine.link", "gateway.adapter", "cert.metadata", "notifications.send", "events.publisher"},
			},
			build: func(r *registry) any {
				m := &gateway.Module{
					Env:      env,
					Store:    View(need[port.Store](r, "control.store"), func(tx port.Tx) gateway.Repo { return tx }),
					Machine:  d.Daemon,
					Events:   need[*events.Log](r, "events.publisher"),
					Notifier: need[*notify.Module](r, "notifications.send"),
					Gateway:  need[port.Gateway](r, "gateway.adapter"),
					Process:  d.GatewayProcess,
					Console:  d.Console,
					Log:      d.Log,
				}
				r.provide("gateway.operations", m)
				r.provide("gateway.changed", m)
				return m
			},
		},
		{
			contract: module.Contract{
				Name:     "cert",
				Owns:     []string{"cert.acme-orders", "cert.remote-cli-flow"},
				Provides: []string{"cert.operations"},
				Requires: []string{"control.store", "clock", "machine.link", "acme.client", "cert.metadata", "gateway.changed", "notifications.send", "events.publisher", "setting.values"},
			},
			build: func(r *registry) any {
				return &cert.Module{
					Env:      env,
					Store:    View(need[port.Store](r, "control.store"), func(tx port.Tx) cert.Repo { return tx }),
					Planner:  planner,
					Machine:  d.Daemon,
					Events:   need[*events.Log](r, "events.publisher"),
					ACME:     cert.ACME{Client: need[port.ACME](r, "acme.client"), Directory: d.ACMEDirectory, Contact: d.ACMEContact, Sealer: d.Sealer, Challenges: challenges},
					Notifier: need[*notify.Module](r, "notifications.send"),
					Values:   need[*setting.Module](r, "setting.values"),
					Requests: disp,
					Log:      d.Log,
					Changed:  need[*gateway.Module](r, "gateway.changed"),
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "node",
				Owns:     []string{"node.directory", "node.tokens", "node.desired", "node.sync-jobs", "node.restore-jobs", "node.platform-keys"},
				Provides: []string{"node.operations"},
				Requires: []string{"control.store", "clock", "ids", "host.metrics.stream", "service.inventory.read", "host.capabilities.read", "node.telemetry.sink", "sso.ticket-keys", "policy.roles", "setting.values", "gateway.operations", "notifications.forward", "notifications.forward.source"},
			},
			build: func(r *registry) any {
				st := need[port.Store](r, "control.store")
				ssoMod := need[*sso.Module](r, "sso.ticket-keys")
				sink := need[telemetrySinkBundle](r, "node.telemetry.sink")
				m := &node.Module{
					Env:                    env,
					Store:                  View(st, func(tx port.Tx) port.NodeRepo { return tx }),
					Sealer:                 d.Sealer,
					SSOKeys:                ssoMod.PublicTicketKeys,
					SyncSSOKeys:            ssoMod.SyncVerifyKeys,
					RunHostMetrics:         need[func(context.Context, time.Duration, func([]byte) error) error](r, "host.metrics.stream"),
					Inventory:              need[node.InventorySource](r, "service.inventory.read"),
					HostCapabilities:       need[module.HostCapabilitySource](r, "host.capabilities.read"),
					Log:                    d.Log,
					Telemetry:              sink.ingest,
					OnLocalTelemetryChange: sink.reconcile,
					NotifyForward:          need[node.NotifyForwardReceiver](r, "notifications.forward"),
					NotifyForwardSource:    need[node.NotifyForwardSource](r, "notifications.forward.source"),
					Portable: &node.ControlPortable{
						Clock:   need[clock.Clock](r, "clock"),
						Policy:  View(st, func(tx port.Tx) port.PolicyRepo { return tx }),
						Setting: View(st, func(tx port.Tx) port.SettingRepo { return tx }),
						Gateway: View(st, func(tx port.Tx) port.GatewayRepo { return tx }),
					},
				}
				confirmSlot.target = m
				return m
			},
		},
		{
			contract: module.Contract{
				Name:     "discovery",
				Owns:     []string{"discovery.ignored", "discovery.bookkeeping"},
				Provides: []string{"discovery.operations"},
				Requires: []string{"control.store", "clock", "ids", "machine.link", "setting.values", "service.inventory.view"},
			},
			build: func(r *registry) any {
				return &discovery.Module{
					Env:      env,
					Store:    View(need[port.Store](r, "control.store"), func(tx port.Tx) discovery.Repo { return tx }),
					Machine:  d.Daemon,
					Records:  need[*service.Module](r, "service.inventory.view"),
					Values:   need[*setting.Module](r, "setting.values"),
					Requests: disp,
					Log:      d.Log,
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "backup",
				Owns:     []string{"backup.recovery-keys", "backup.targets", "backup.policies", "backup.runs", "backup.snapshots", "backup.leases"},
				Provides: []string{"backup.operations"},
				Requires: []string{"control.store", "sealer", "clock", "ids", "notifications.send", "audit.records"},
			},
			build: func(r *registry) any {
				return &backup.Module{
					Store:      View(need[port.Store](r, "control.store"), func(tx port.Tx) port.BackupRepo { return tx }),
					Sealer:     need[port.Sealer](r, "sealer"),
					Clock:      need[clock.Clock](r, "clock"),
					IDs:        need[ids.IDs](r, "ids"),
					Notifier:   need[*notify.Module](r, "notifications.send"),
					Audit:      need[*audit.Log](r, "audit.records"),
					Blobs:      d.BackupBlobs,
					Codec:      d.BackupCodec,
					RecCodec:   d.RecoveryCodec,
					Hub:        d.HubSnapshotter,
					MasterKeys: d.MasterKeyReader,
				}
			},
		},
		{
			contract: module.Contract{
				Name:     "plugin",
				Provides: []string{"plugin.configuration"},
			},
			build: func(_ *registry) any { return &plugin.Module{} },
		},
	}
}

// controlContracts derives the declared capability graph directly from parts
// so contracts and runtime assembly share a single source of truth.
func controlContracts() []module.Contract {
	parts := controlPartsWith(Deps{}, &opMetas{}, &cert.Challenges{}, &machine.Planner{}, &dispatch.Dispatcher{}, nil)
	out := make([]module.Contract, len(parts))
	for i, p := range parts {
		out[i] = p.contract
	}
	return out
}

func assemble(d Deps, checkContractModes bool) (*App, error) {
	if d.LoginDecoy == "" {
		return nil, errors.New("control plane: no login decoy hash (made at the start)")
	}
	metas := &opMetas{}
	challenges := &cert.Challenges{}
	planner := &machine.Planner{
		Link:    d.Daemon,
		Pending: View(d.Store, func(tx port.Tx) port.PendingRepo { return tx }),
		Clock:   d.Clock,
	}
	disp := &dispatch.Dispatcher{
		Daemon:      d.Daemon,
		WebReadOnly: d.CTL.ReadOnly,
		Contract:    contract.Fingerprint,
		Log:         d.Log,
	}

	var ctlOutbox *outbox.Relay
	if d.Store != nil && d.Clock != nil && d.IDs != nil {
		ctlOutbox = outbox.NewRelay(outbox.Config{
			Store: ctlOutboxStore{store: d.Store},
			Now:   d.Clock.Now,
			NewID: d.IDs.New,
			Log:   d.Log,
		})
	}
	parts := controlPartsWith(d, metas, challenges, planner, disp, ctlOutbox)
	reg, err := assembleParts(parts)
	if err != nil {
		return nil, err
	}
	disp.HostCaps = need[module.HostCapabilitySource](reg, "host.capabilities.read")

	note := partOf[*notify.Module](reg, "notify")
	if ctlOutbox != nil {
		note.RegisterOutbox(ctlOutbox)
	}

	id := partOf[*identity.Module](reg, "identity")
	ssoMod := partOf[*sso.Module](reg, "sso")
	pol := partOf[*policy.Module](reg, "policy")
	set := partOf[*setting.Module](reg, "setting")
	svcs := partOf[*service.Module](reg, "service")
	accts := partOf[*account.Module](reg, "account")
	keys := partOf[*sshkey.Module](reg, "sshkey")
	secrets := partOf[*secret.Module](reg, "secret")
	accessMod := partOf[*access.Module](reg, "access")
	auditLog := partOf[*audit.Log](reg, "audit.authz")
	auditModule := &audit.Module{Log: auditLog}
	sshdModule := partOf[*sshd.Module](reg, "sshd")
	runtimeModule := partOf[*runtimes.Module](reg, "runtime")
	evlog := partOf[*events.Log](reg, "system.events")
	rec := partOf[*reconcile.Module](reg, "reconcile")
	gw := partOf[*gateway.Module](reg, "gateway")
	mon := partOf[*monitor.Module](reg, "monitor")
	if ctlOutbox != nil {
		mon.RegisterOutbox(ctlOutbox)
	}
	certs := partOf[*cert.Module](reg, "cert")
	pluginModule := partOf[*plugin.Module](reg, "plugin")
	nodeMod := partOf[*node.Module](reg, "node")
	disc := partOf[*discovery.Module](reg, "discovery")
	telemHub := partOf[*telemetry.Hub](reg, "telemetry")
	jitMod := partOf[*jit.Module](reg, "jit")
	backupMod := partOf[*backup.Module](reg, "backup")
	rd := partOf[*feed.Reader](reg, "feed")
	pdp := partOf[*authz.PDP](reg, "authz")

	modules := []module.Module{id, ssoMod, pol, set, note, svcs, accts, keys, secrets, accessMod, auditModule, sshdModule, runtimeModule, evlog, rec, gw, mon, certs, pluginModule, nodeMod, disc, telemHub, jitMod, backupMod}
	ops, err := Ops(modules...)
	if err != nil {
		return nil, err
	}
	if err := module.ValidateContracts(modules, controlContracts()); err != nil {
		return nil, err
	}
	if err := completeWith(ops, checkContractModes); err != nil {
		return nil, err
	}
	if err := set.Load(configured(id, ssoMod, pol, set, note, svcs, accts, keys, secrets, auditModule, rec, gw, mon, certs, pluginModule, disc)); err != nil {
		return nil, err
	}

	disp.PDP = pdp
	disp.Audit = auditLog
	disp.Ops = ops
	metas.ops = ops
	pol.Fields = metas.Fields
	pdp.Fields = metas.Fields
	disp.Services = svcs
	disp.DropPlan = rec.Drop
	router := nodeMod.Router()
	disp.Node = router
	svcs.Backups = backupMod
	backupMod.Relay = router
	backupMod.LocalNodeID = router.LocalID
	nodeMod.BackupBridge = backupMod
	backupTmpDir := strings.TrimSpace(d.BackupTempDir)
	if backupTmpDir == "" && d.HubSnapshotter != nil {
		backupTmpDir = strings.TrimSpace(d.HubSnapshotter.TempDir())
	}
	if backupTmpDir != "" {
		if err := os.MkdirAll(backupTmpDir, 0o700); err != nil {
			return nil, fmt.Errorf("prepare backup temp dir: %w", err)
		}
		backupMod.TempDir = backupTmpDir
		nodeMod.BackupTempDir = backupTmpDir
	}
	nodeMod.BackupBlobs = d.BackupBlobs
	nodeMod.BackupCodec = d.BackupCodec
	if hs, ok := d.Daemon.(port.HostBackupStreamer); ok {
		backupMod.HostStream = hs
		nodeMod.HostBackup = hs
	}
	nodeMod.DescribeFacts = disp.DescribeLocal
	nodeMod.DropPlan = rec.Drop
	pdp.LocalNode = router.LocalID
	if checkContractModes {
		if err := pdp.Init(context.Background()); err != nil {
			return nil, err
		}
	}
	nodeMod.Target = func(ctx context.Context, caller module.Caller, op api.Op, raw json.RawMessage) (api.OpMeta, module.Resource, error) {
		spec, ok := api.Ops[op]
		if !ok {
			return api.OpMeta{}, module.Resource{}, api.ErrorText(api.CodeInvalid, api.Detail("err.detail.host.unknown_op", "op", fmt.Sprint(op)), fmt.Sprintf("unknown operation %s", op))
		}
		params := spec.New()
		if len(raw) > 0 {
			if err := api.DecodeStrict(raw, params); err != nil {
				return api.OpMeta{}, module.Resource{}, err
			}
		}
		return disp.LoadLocal(ctx, caller, op, params, raw)
	}
	evlog.Subscribe(reconcile.BusinessKinds, rec.Trigger)
	handlers := feed.Handlers(note, rec, mon)
	if err := feed.ValidateHandlers(handlers, feed.ConsumedEvents(rec.Kinds())); err != nil {
		return nil, err
	}
	if id != nil && jitMod != nil {
		id.OnSessionsEnded = func(ctx context.Context, sessionIDs []string) error {
			var errs []error
			for _, sid := range sessionIDs {
				if err := jitMod.RevokeBinding(ctx, djit.BindingLogin, sid); err != nil {
					errs = append(errs, err)
				}
			}
			return errors.Join(errs...)
		}
		id.OnAccountEnded = func(ctx context.Context, account string) error {
			return jitMod.RevokeByAccount(ctx, account)
		}
		id.OnTokenEnded = func(ctx context.Context, tokenID string) error {
			return jitMod.RevokeBinding(ctx, djit.BindingToken, tokenID)
		}
	}
	return &App{
		Dispatcher: disp, Identity: id, Policy: pol, Notify: note, Feed: rd,
		Reconcile: rec, Gateway: gw, Audit: auditLog, Planner: planner,
		Challenges: challenges, Cert: certs, link: d.Daemon,
		finish: map[string]module.Finisher{
			service.Kind: svcs, account.Kind: accts, sshkey.Kind: keys,
			secret.Kind: secrets, cert.Kind: certs, cert.KindRevoke: certs.Revocations(),
		},
		Redeliveries: svcs, Discovery: disc, log: d.Log,
		Monitor: mon, Node: nodeMod, SSO: ssoMod, Telemetry: telemHub, JIT: jitMod, Backup: backupMod, Outbox: ctlOutbox,
	}, nil
}

func configured(mods ...module.Module) []ds.Set {
	var out []ds.Set
	for _, m := range mods {
		if c, ok := m.(module.Configurer); ok {
			out = append(out, c.Settings())
		}
	}
	return out
}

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

func noResource(l module.ResourceLoader) bool {
	return reflect.ValueOf(l).Pointer() == reflect.ValueOf(module.NoResource).Pointer()
}

type ctlOutboxStore struct{ store port.Store }

func (s ctlOutboxStore) ClaimDueOutbox(ctx context.Context, now int64, leaseToken string, leaseUntil int64, limit int) ([]outbox.Record, error) {
	var out []outbox.Record
	err := s.store.Write(ctx, func(tx port.Tx) error {
		var err error
		out, err = tx.ClaimDueOutbox(now, leaseToken, leaseUntil, limit)
		return err
	})
	return out, err
}

func (s ctlOutboxStore) MarkOutboxSent(ctx context.Context, id, leaseToken string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error { return tx.MarkOutboxSent(id, leaseToken, now) })
}

func (s ctlOutboxStore) MarkOutboxRetry(ctx context.Context, id, leaseToken string, attempts int, nextAttemptAt int64, lastErr string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error {
		return tx.MarkOutboxRetry(id, leaseToken, attempts, nextAttemptAt, lastErr, now)
	})
}

func (s ctlOutboxStore) MarkOutboxDead(ctx context.Context, id, leaseToken string, attempts int, lastErr string, now int64) error {
	return s.store.Write(ctx, func(tx port.Tx) error {
		return tx.MarkOutboxDead(id, leaseToken, attempts, lastErr, now)
	})
}

func (s ctlOutboxStore) ResetLeasedOutbox(ctx context.Context, now int64) (int64, error) {
	var n int64
	err := s.store.Write(ctx, func(tx port.Tx) error {
		var err error
		n, err = tx.ResetLeasedOutbox(now)
		return err
	})
	return n, err
}
