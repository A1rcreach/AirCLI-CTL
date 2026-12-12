// Package world runs the complete daemon in-process — real store, real
// journal and wire protocol, every module — on top of the in-memory fakes.
// Use-case tests talk to it through the real client as a chosen user.
package world

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/backend"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/backend/nohup"
	systemdbackend "github.com/A1rcreach/AirCLI-CTL/internal/adapter/backend/systemd"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/caddy"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/signkey"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/daemon"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	dgateway "github.com/A1rcreach/AirCLI-CTL/internal/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/procfs"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakecaddy"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakes"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

// Root is the managed root inside the fake filesystem.
const Root = "/aircreach"

// CTLUnit is the CTL service unit of the world's daemon; GatewayUnit
// the gateway program's.
const (
	CTLUnit     = "airctl-ctl.service"
	GatewayUnit = "caddy.service"
)

// OIDCIssuer is the OIDC provider issuer of the world's daemon.
const OIDCIssuer = "https://ctl.test"

// World is one in-process daemon.
type World struct {
	T          *testing.T
	Layout     layout.Layout
	DB         *sqlite.DB
	DBPath     string
	ProcRoot   string // the /proc the nohup backend reads
	Caddy      *fakecaddy.Admin
	Creds      *fakes.Creds
	Files      *fakes.Files
	Accounts   *fakes.Accounts
	UnitFiles  *fakes.UnitFiles
	Units      *fakes.Units
	Dropped    *fakes.Dropped
	Ports      *fakes.Ports
	Procs      *fakes.Procs
	Containers *fakes.Containers
	Tree       *fakes.Tree
	Watcher    *fakes.Watcher
	Mounts     *fakes.Mounts
	Packages   *fakes.Packages
	Sshd       *fakes.Sshd
	App        *wiring.App
	// Options in effect.
	Opts Options

	sock   string
	call   sync.Mutex // serializes As so the principal is unambiguous
	seeded bool       // the accounts alice and bob exist
	uid    atomic.Uint32
	stop   func()
}

// Options adjust a world.
type Options struct {
	// RealPeer keeps the kernel peer credential as the caller (As then
	// cannot choose a user); transport tests use it.
	RealPeer bool
	// MaxPerUID bounds connections per uid (default 64).
	MaxPerUID int
	// Channels are extra notification channels.
	Channels []port.NotifyChannel
	// Delegation configures the delegate account (zero: off).
	Delegation identity.Delegation
}

// The world's gateway: Caddy's admin API is fakecaddy on a socket in the
// test's directory; the configuration directory belongs to the gateway
// account.
const (
	GatewayConfig = "/etc/caddy/airctl.caddyfile"
	GatewayUID    = 997
	ConsoleSocket = "/run/airctl-ctl/http.sock"
)

// New starts a world with an admin user "alice" (sudo) and a plain user
// "bob".
func New(t *testing.T) *World { return NewWith(t, Options{}) }

// NewWith starts a world with options.
func NewWith(t *testing.T, o Options) *World {
	t.Helper()
	if o.MaxPerUID == 0 {
		o.MaxPerUID = 64
	}
	w := &World{T: t, Layout: layout.Layout{Root: Root}, Opts: o}
	w.Files = fakes.NewFiles(Root, w.Layout.OpBackups(), w.Layout.Keys(), w.Layout.Scratch(),
		w.Layout.Archives(), "/etc/systemd/system", "/lib/systemd/system", "/etc/ssh/sshd_config.d", "/etc/sudoers.d",
		"/home/ops", "/home/alice", "/home/bob")
	for k := range map[string]bool{"server": true, "workspace": true, "agents": true, "container": true, "system": true} {
		_ = w.Files.EnsureDir(w.Layout.Kind(k), layout.KindMode, 0, 1000)
	}
	_ = w.Files.EnsureDir("/etc/caddy", 0o750, GatewayUID, GatewayUID)
	w.Accounts = fakes.NewAccounts(w.Files)
	w.Accounts.AddUser("alice", "sudo")
	w.Accounts.AddUser("bob")
	w.UnitFiles = fakes.NewUnitFiles(w.Files, "/etc/systemd/system")
	w.Units = fakes.NewUnits(w.UnitFiles)
	w.Units.Identity = func(user, group string) (uint32, uint32) {
		var uid, gid uint32
		if u, err := w.Accounts.User(user); err == nil {
			uid = u.UID
		}
		if g, err := w.Accounts.Group(group); err == nil {
			gid = g.GID
		}
		return uid, gid
	}
	w.Procs = &fakes.Procs{Units: w.Units}
	w.Dropped = fakes.NewDropped()
	w.Ports = &fakes.Ports{}
	w.Containers = &fakes.Containers{Up: map[string]bool{}}
	w.Tree = fakes.NewTree(w.Files)
	w.Watcher = &fakes.Watcher{C: make(chan port.TreeEvent, 16)}
	w.Mounts = &fakes.Mounts{M: map[string][]string{}}
	w.Packages = &fakes.Packages{Installed_: map[string]bool{}}
	w.Sshd = &fakes.Sshd{Path: "/etc/ssh/sshd_config.d/10-airctl.conf"}
	dir := t.TempDir()
	w.ProcRoot = t.TempDir() // an empty /proc: no nohup process runs
	w.Creds = &fakes.Creds{}
	w.DBPath = filepath.Join(dir, "airctl.db")
	w.sock = filepath.Join(dir, "api.sock")
	caddyAdmin, err := fakecaddy.Serve(filepath.Join(dir, "caddy-admin.sock"))
	if err != nil {
		t.Fatal(err)
	}
	w.Caddy = caddyAdmin
	t.Cleanup(func() { _ = caddyAdmin.Close() })
	w.start()
	t.Cleanup(w.Stop)
	return w
}

func (w *World) start() {
	t := w.T
	db := teststore.Open(t, w.DBPath)
	w.DB = db
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	app, err := wiring.Build(wiring.Deps{
		Layout: w.Layout, OpsUser: "ops", OpsGroup: "ops", Clock: clock.System{}, IDs: ids.Random{Clock: clock.System{}}, Log: log,
		Store: db, Files: w.Files, Units: w.Units, Accounts: w.Accounts,
		Backends: backend.NewRegistry(&systemdbackend.Backend{Units: w.Units, UnitFiles: w.UnitFiles},
			&nohup.Backend{Root: w.Layout.Root, Proc: procfs.Proc{Root: w.ProcRoot}}),
		Dropped: w.Dropped, KeyGen: &fakes.KeyGen{FS: w.Files}, Ports: w.Ports, Procs: w.Procs, Containers: w.Containers,
		Mounts: w.Mounts, Watcher: w.Watcher, Scanner: w.Tree,
		Packages: w.Packages, Anchor: &fakes.Anchor{}, Sshd: w.Sshd, SshUnit: "ssh.service",
		AptGet: "/usr/bin/apt-get", Creds: w.Creds, Unsealer: w.Creds, SigningKeys: signkey.Generator{}, OIDC: identity.OIDC{Issuer: OIDCIssuer}, CTLUnit: CTLUnit, CredExec: "/usr/local/bin/airctl", Channels: w.Opts.Channels,
		Delegation:     w.Opts.Delegation,
		GatewayRuntime: &caddy.Runtime{Admin: w.Caddy.Socket, Config: GatewayConfig, Files: w.Files},
		Gateway:        gateway.Settings{Console: dgateway.Console{Socket: ConsoleSocket}, Unit: GatewayUnit},
	})
	if err != nil {
		t.Fatal(err)
	}
	w.App = app
	if !w.Opts.RealPeer {
		app.Dispatcher.Resolver = asUID{app.Dispatcher.Resolver, w}
	}
	srv := &daemon.Server{Dispatcher: app.Dispatcher, Log: log, Clock: clock.System{}, MaxPerUID: w.Opts.MaxPerUID}
	l, err := daemon.Listen(w.sock, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Serve(ctx, l, daemon.PeerCredAdmission{}); close(done) }()
	w.stop = func() { cancel(); <-done; db.Close() }
	if !w.seeded {
		w.seeded = true
		w.Account("alice", access.RoleAdmin, "alice")
		w.Account("bob", access.RoleMember, "bob")
		w.Account("ops", "operator", "ops")
	}
}

// Account stores an account bound to the host account host ("" =
// unbound) directly in the database, as an administrator would create it.
func (w *World) Account(name, role, host string) {
	w.T.Helper()
	a := port.Account{User: name, Role: role, CreatedAt: fakes.Start.Unix(), UpdatedAt: fakes.Start.Unix()}
	if host != "" {
		u, err := w.Accounts.User(host)
		if err != nil {
			w.T.Fatalf("no host user %s", host)
		}
		a.HostUser, a.HostUID = u.Name, u.UID
	}
	if err := w.DB.Write(context.Background(), func(tx port.Tx) error { return tx.PutAccount(a) }); err != nil {
		w.T.Fatal(err)
	}
}

// Sock is the daemon's socket path.
func (w *World) Sock() string { return w.sock }

// Pass runs one reconcile pass synchronously.
func (w *World) Pass(ctx context.Context) { w.App.Scheduler.Pass(ctx) }

// asUID resolves every connection as the world's current user, standing
// in for the kernel peer credentials of a real client.
type asUID struct {
	dispatch.Resolver
	w *World
}

func (a asUID) Resolve(ctx context.Context, p access.Peer) (access.Subject, error) {
	p.UID = a.w.uid.Load()
	return a.Resolver.Resolve(ctx, p)
}

// Stop stops the daemon (idempotent).
func (w *World) Stop() {
	if w.stop != nil {
		w.stop()
		w.stop = nil
	}
}

// Restart simulates a daemon restart: recovery runs on the same state.
func (w *World) Restart() *RecoveryReport {
	w.Stop()
	w.start()
	rep, err := w.App.Journal.Recover(context.Background())
	if err != nil {
		w.T.Fatal(err)
	}
	for _, sweep := range w.App.Scheduler.Sweeps {
		if err := sweep(context.Background()); err != nil {
			w.T.Fatal(err)
		}
	}
	return &RecoveryReport{Committed: rep.Committed, RolledBack: rep.RolledBack, Failed: rep.Failed}
}

// RecoveryReport mirrors the journal's report.
type RecoveryReport struct{ Committed, RolledBack, Failed []string }

// As calls op as the named user ("root" for uid 0) and decodes into out.
func (w *World) As(user string, op api.Op, params, out any) error {
	w.T.Helper()
	var uid uint32
	if user != "root" {
		u, err := w.Accounts.User(user)
		if err != nil {
			w.T.Fatalf("no user %s", user)
		}
		uid = u.UID
	}
	w.call.Lock()
	defer w.call.Unlock()
	w.uid.Store(uid)
	c, err := apiclient.Dial(w.sock)
	if err != nil {
		w.T.Fatal(err)
	}
	defer c.Close()
	return c.Call(op, params, out)
}

// AsWith calls op as user with an envelope (token, via, acting).
func (w *World) AsWith(user string, env apiclient.Envelope, op api.Op, params, out any) error {
	w.T.Helper()
	u, err := w.Accounts.User(user)
	if err != nil {
		w.T.Fatalf("no user %s", user)
	}
	w.call.Lock()
	defer w.call.Unlock()
	w.uid.Store(u.UID)
	c, err := apiclient.Dial(w.sock)
	if err != nil {
		w.T.Fatal(err)
	}
	defer c.Close()
	return c.CallAs(env, op, params, out)
}

// Must calls op and fails the test on error.
func (w *World) Must(user string, op api.Op, params, out any) {
	w.T.Helper()
	if err := w.As(user, op, params, out); err != nil {
		w.T.Fatalf("%s %s: %v", user, op, err)
	}
}

// Code returns the API error code of err ("" for nil).
func Code(err error) api.Code {
	if err == nil {
		return ""
	}
	var e *api.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return "?" + api.Code(err.Error())
}

// Grant has admin alice permit role (created if missing) the operations
// on plain services. Role "bob" is a convenience: bob is given it.
func (w *World) Grant(role string, ops ...string) int64 {
	w.T.Helper()
	_ = w.As("alice", api.OpPolicyRoleCreate, api.PolicyRoleParams{Name: role}, nil)
	var r api.PolicyGrantResult
	w.Must("alice", api.OpPolicyGrant, api.PolicyGrantParams{Role: role, Ops: ops, Note: "test"}, &r)
	if role == "bob" {
		w.Must("root", api.OpIdentityAccountSetRole, api.AccountRoleParams{Name: "bob", Role: "bob"}, nil)
	}
	return r.ID
}
