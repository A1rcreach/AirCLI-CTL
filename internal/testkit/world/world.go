// Package world runs the complete system in-process: the host agent (real
// store, journal and wire protocol, every module, on top of the
// in-memory fakes) and the control service's control plane in front of it
// (ctl.db, ctl.sock, the link). Use-case tests talk to ctl.sock through
// the real client as a chosen user, like the CLI does; the control plane
// authorizes and forwards to the host agent over the link.
package world

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	acmeclient "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/acme"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakeacme"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakedocker"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakekube"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/backupfmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/blobstore"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/blobstore/filesystem"
	ctlcaddy "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/caddy"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"

	ctlaudit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"

	"crypto/rand"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/masterkey"
	ctlsqlite "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	ctlmodule "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	ctlwiring "github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	dnotify "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/ctlstore"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/install"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/linkca"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/wiring"
	dgateway "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/daemon"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/docker"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/kube"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/systemd"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

// Root is the managed root inside the fake filesystem.
const Root = "/aircreach"

// ControlUnit is the control service unit of the world's daemon.
const ControlUnit = install.DefaultControlUnit

// ownUnits are the completed default own units of the world's daemon.
var ownUnits = install.DefaultConfig().Units

// World is one in-process daemon.
type World struct {
	T      *testing.T
	Layout layout.Layout
	DB     *sqlite.DB
	DBPath string
	// Gateway is the control service's gateway process (its generations).
	Gateway *Gateway
	Creds   *hostfake.Creds
	// MasterKey is the control service's master key (random per world).
	MasterKey *masterkey.Key
	Files     *hostfake.Files
	// LinkCA is the host agent's link CA (Options.LinkCA; nil otherwise).
	LinkCA *linkca.CA
	// CTLLink is the CTL link's certificate (Options.LinkCA with
	// Options.TCPLink; nil otherwise): each link connection is admitted
	// with its current serial, as a dial reading the bundle is, and the
	// host agent checks it at every frame.
	CTLLink   *linkca.Link
	Accounts  *hostfake.Accounts
	UnitFiles *hostfake.UnitFiles
	Units     *hostfake.Units
	Dropped   *hostfake.Dropped
	Ports     *hostfake.Ports
	Procs     *hostfake.Procs
	Tree      *hostfake.Tree
	Watcher   *hostfake.Watcher
	// DockerSocket is where the host agent's docker backend dials; nothing
	// listens there until StartDocker (the runtime is not_installed).
	DockerSocket string
	// DaemonJSON is the engine's configuration file engine.set writes.
	DaemonJSON string
	// DockerArchives is where the docker backend writes a container's
	// Kubeconfig is the kubeconfig the host agent's kube backend reads;
	// StartKube writes it.
	Kubeconfig string
	Kube       *fakekube.Server
	// archives (a real directory: the engine's data goes there).
	DockerArchives string
	Docker         *fakedocker.Engine
	Packages       *hostfake.Packages
	Sshd           *hostfake.Sshd
	App            *wiring.App
	// ACME is the fake ACME server (Options.ACME).
	ACME *fakeacme.Server
	// CTL is the control plane and CTLDB its database.
	CTL       *ctlwiring.App
	CTLDB     *ctlsqlite.DB
	CTLDBPath string
	// Options in effect.
	Opts Options

	sock    string
	link    string // the host agent socket the control service's link dials
	ctlSock string
	call    sync.Mutex // serializes As so the principal is unambiguous
	ctl     spi.User   // the control service's host account
	// ctlUID is the uid the host agent takes for the control service: its host
	// account's, or the test process's own with RealPeer (transport tests
	// then speak as the control service).
	ctlUID uint32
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
	// ChannelSenders are the control service's notification channel adapters.
	ChannelSenders map[dnotify.ChannelKind]ctlport.ChannelSender
	// TCPLink admits the control service's link connections as the mutual TLS
	// link (Peer.Cert), while the CTL side still dials the link socket:
	// it shows the host agent's own refusal of plaintext. With LinkCA the
	// certificate is the CTL link's real one (World.CTLLink).
	TCPLink bool
	// PrivilegedServices are the host agent configuration's privileged_services.
	PrivilegedServices []string
	// Clock is the control service's clock (default the system's): a test
	// moves it to reach certificate expiry and renewal times.
	Clock *hostfake.Clock
	// ACME starts a fake ACME server (World.ACME) the control service orders
	// from; its HTTP-01 validation asks the control service's HTTP handler.
	ACME bool
	// LinkCA gives the host agent a link CA (World.LinkCA), as a mutual_tls
	// remote CLI entry does.
	LinkCA bool
}

// The world's gateway: the control service's child (World.Gateway); its
// console route reaches the control service's socket, and the host agent places
// the certificates in the control service's runtime directory (systemd makes
// it for the CTL unit), owned by the control service's account.
const (
	ConsoleSocket = "/run/airctl-ctl/http.sock"
	CTLRuntime    = "/run/airctl-ctl"
	PlacementRoot = CTLRuntime + "/certs"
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
	w.Files = hostfake.NewFiles(Root, "/etc/systemd/system", "/lib/systemd/system", "/etc/ssh/sshd_config.d", "/etc/sudoers.d",
		"/home/ops", "/home/alice", "/home/bob", "/usr/bin")
	// the builtin service root, as admin install makes it
	_ = w.Files.EnsureDir(w.Layout.Home(layout.BuiltinRoot), layout.HomeMode, 0, 1000)
	w.Accounts = hostfake.NewAccounts(w.Files)
	w.Accounts.AddUser("alice", "sudo")
	w.Accounts.AddUser("bob")
	w.ctl = w.Accounts.AddUser("airctl-ctl")
	// AirCreach's own tree as admin install makes it (layout.Tree)
	uid := map[layout.Principal]int{layout.Root: 0, layout.Control: int(w.ctl.UID), layout.Ops: 0}
	gid := map[layout.Principal]int{layout.Root: 0, layout.Control: int(w.ctl.GID), layout.Ops: 1000}
	for _, d := range w.Layout.Tree() {
		if err := w.Files.EnsureDir(d.Path, d.Mode, uid[d.Owner], gid[d.Group]); err != nil {
			t.Fatal(err)
		}
	}
	// the control service's runtime directory, as systemd makes it for its
	// unit (RuntimeDirectory=): the host agent places the certificates in
	// certs/
	_ = w.Files.EnsureDir("/run", 0o755, 0, 0)
	_ = w.Files.EnsureDir(CTLRuntime, 0o750, int(w.ctl.UID), int(w.ctl.GID))
	w.ctlUID = w.ctl.UID
	if o.RealPeer {
		w.ctlUID = uint32(os.Getuid())
	}
	w.UnitFiles = hostfake.NewUnitFiles(w.Files, "/etc/systemd/system")
	w.Units = hostfake.NewUnits(w.UnitFiles)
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
	w.Procs = &hostfake.Procs{Units: w.Units}
	w.Dropped = hostfake.NewDropped()
	w.Ports = &hostfake.Ports{}
	w.Tree = hostfake.NewTree(w.Files)
	w.Watcher = &hostfake.Watcher{C: make(chan spi.TreeEvent, 16)}
	w.Packages = &hostfake.Packages{Installed_: map[string]bool{}}
	w.Sshd = &hostfake.Sshd{Path: "/etc/ssh/sshd_config.d/10-airctl.conf"}
	dir := t.TempDir()
	w.DockerSocket = filepath.Join(dir, "docker.sock")
	w.Kubeconfig = filepath.Join(dir, "kubeconfig")
	w.DaemonJSON = filepath.Join(dir, "daemon.json")
	w.DockerArchives = filepath.Join(dir, "archives")
	if err := os.Mkdir(w.DockerArchives, 0o700); err != nil {
		t.Fatal(err)
	}
	w.Creds = &hostfake.Creds{}
	w.DBPath = filepath.Join(dir, "airctl.db")
	w.sock = filepath.Join(dir, "api.sock")
	w.link = filepath.Join(dir, "link.sock")
	w.ctlSock = filepath.Join(dir, "ctl.sock")
	w.Gateway = &Gateway{w: w, dir: dir}
	t.Cleanup(w.Gateway.close)
	w.start()
	t.Cleanup(w.Stop)
	w.startCTL()
	return w
}

func (w *World) start() {
	t := w.T
	db := teststore.Open(t, w.DBPath)
	w.DB = db
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if w.Opts.LinkCA {
		w.LinkCA = &linkca.CA{Creds: w.Creds, Files: w.Files, Clock: clock.System{}, IDs: ids.Random{Clock: clock.System{}}, Dir: w.Layout.LinkCA()}
		if err := w.LinkCA.Open(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	links := map[string]*linkca.Link{}
	if w.LinkCA != nil && w.Opts.TCPLink {
		w.CTLLink = &linkca.Link{CA: w.LinkCA, Name: api.ChannelCTL, File: path.Join(w.Layout.Channels(), "ctl-bundle.pem"), GID: int(w.ctl.GID)}
		if err := w.CTLLink.Ensure(); err != nil {
			t.Fatal(err)
		}
		links[api.ChannelCTL] = w.CTLLink
	}
	app, err := wiring.Build(wiring.Deps{
		Layout: w.Layout, OpsUser: "ops", OpsGroup: "ops", Clock: clock.System{}, IDs: ids.Random{Clock: clock.System{}}, Log: log,
		Store: db, Files: w.Files, Units: w.Units, Accounts: w.Accounts, UnitFiles: w.UnitFiles,
		Backends: spi.MustBackendSet(&systemd.Backend{Units: w.Units, UnitFiles: w.UnitFiles, Protected: []string{ownUnits.Agent, ownUnits.AgentSocket, ownUnits.GatewayHTTP, ownUnits.GatewayHTTPS, ControlUnit}, Clock: clock.System{}},
			&docker.Backend{Socket: w.DockerSocket, DaemonJSON: w.DaemonJSON, Units: w.Units, Files: w.Files, Clock: clock.System{}, Archives: w.DockerArchives},
			&kube.Backend{Kubeconfig: w.Kubeconfig, Clock: clock.System{}}),
		Dropped: w.Dropped, KeyGen: &hostfake.KeyGen{FS: w.Files}, Ports: w.Ports, Procs: w.Procs, Signal: w.Procs,
		Watcher: w.Watcher, Scanner: w.Tree,
		Packages: w.Packages, Sink: &hostfake.ExecSink{}, Sshd: w.Sshd, SshUnit: "ssh.service",
		AptGet: "/usr/bin/apt-get", Creds: w.Creds, ControlUnit: ControlUnit, DaemonUnit: ownUnits.Agent,
		AgentSocket: ownUnits.AgentSocket, GatewayHTTPSocket: ownUnits.GatewayHTTP, GatewayHTTPSSocket: ownUnits.GatewayHTTPS, CredExec: "/usr/local/bin/airctl",
		CTLUID: w.ctlUID, CTLUser: w.ctl.Name,
		PlacementRoot: PlacementRoot, PlacementUser: w.ctl.Name,
		PrivilegedServices: w.Opts.PrivilegedServices, LinkCA: w.LinkCA, Links: links,
	})
	if err != nil {
		t.Fatal(err)
	}
	w.App = app
	srv := &daemon.Server{Handler: daemon.AsHandler(app.Dispatcher), Log: log, Clock: clock.System{}, MaxPerUID: w.Opts.MaxPerUID, Certs: worldLinkCert{}}
	if w.LinkCA != nil {
		srv.Certs = w.LinkCA
	}
	l, err := daemon.Listen(w.sock, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	ll, err := daemon.Listen(w.link, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var adm daemon.Admission = asUID{w}
	if w.Opts.RealPeer {
		adm = daemon.PeerCredAdmission{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	go func() { _ = srv.Serve(ctx, l, adm); done <- struct{}{} }()
	go func() {
		_ = srv.Serve(ctx, ll, linkAdmission{w})
		done <- struct{}{}
	}()
	w.stop = func() { cancel(); <-done; <-done; db.Close() }
}

// worldLinkCertID is the certificate the world's TCP link (Opts.TCPLink
// without a link CA) is admitted with, without a handshake; worldLinkCert
// keeps it valid.
var worldLinkCertID = access.Cert{Link: api.ChannelCTL, Serial: "11"}

type worldLinkCert struct{}

func (worldLinkCert) Valid(link, serial string) bool {
	return access.Cert{Link: link, Serial: serial} == worldLinkCertID
}

// startCTL starts the control plane in front of the host agent: ctl.db,
// the link to the host agent (its own socket, admitted as the control service's
// account) and ctl.sock, whose peers the world resolves as its current
// user. The accounts alice (admin), bob (user) and ops (user) are
// bound to the host users of the same names.
func (w *World) startCTL() {
	t := w.T
	raw := make([]byte, masterkey.Size)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	w.MasterKey, _ = masterkey.New(raw, ids.Random{Clock: clock.System{}})
	clear(raw)
	w.CTLDB, w.CTLDBPath = ctlstore.NewPath(t, w.MasterKey.ID())
	var acme ctlport.ACME
	acmeDir := ""
	if w.Opts.ACME {
		w.ACME = fakeacme.New()
		t.Cleanup(w.ACME.Close)
		acme, acmeDir = acmeclient.Client{}, w.ACME.Directory()
	}
	var ctlClock clock.Clock = clock.System{}
	if w.Opts.Clock != nil {
		ctlClock = w.Opts.Clock
	}
	ctl, err := ctlwiring.Build(ctlwiring.Deps{Store: w.CTLDB, Clock: ctlClock, IDs: ids.Random{Clock: clock.System{}}, Passwords: plainPasswords{}, LoginDecoy: "plain:decoy",
		Sealer: w.MasterKey, BackupCodec: &backupfmt.Codec{IDs: ids.Random{Clock: clock.System{}}}, BackupBlobs: worldBlobFactory(ctlClock, ids.Random{Clock: clock.System{}}), BackupTempDir: filepath.Join(filepath.Dir(w.DBPath), "backup-tmp"), KeyGen: hostfake.SigningKeys{}, Hosts: hosts{w.Accounts}, Daemon: &ctlserver.Daemon{Link: ctlserver.UnixLink{Socket: w.link}}, ChannelSenders: w.Opts.ChannelSenders,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), ServiceUID: w.ctl.UID, Sessions: identity.Sessions{TTL: time.Hour, RemoteTTL: time.Hour},
		OIDCIssuer: OIDCIssuer, Console: dgateway.Console{Socket: ConsoleSocket},
		Gateway: &ctlcaddy.Runtime{Attempts: 3, Pause: 20 * time.Millisecond}, GatewayProcess: w.Gateway, ACME: acme, ACMEDirectory: acmeDir, CTL: api.ControlSettings{Configured: true, SessionTTLSeconds: 3600, ChannelMode: "unix", OIDCIssuer: OIDCIssuer}})
	if err != nil {
		t.Fatal(err)
	}
	w.CTL = ctl
	w.Gateway.mu.Lock()
	w.Gateway.obs = ctl.Gateway
	first := w.Gateway.gen == 0
	w.Gateway.mu.Unlock()
	if first {
		w.Gateway.Start()
	}
	if w.ACME != nil {
		web := httptest.NewServer(&ctlserver.Server{Challenge: ctl.Challenges.Answer})
		t.Cleanup(web.Close)
		w.ACME.Resolve = func(string) string { return strings.TrimPrefix(web.URL, "http://") }
	}
	l, err := ctlserver.ListenLocal(w.ctlSock)
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int64
	local := &ctlserver.Local{Resolve: ctlPeer{w}, Dispatch: ctl.Dispatcher.Dispatch, NewID: func() string { return fmt.Sprintf("ctl-%d", n.Add(1)) }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = local.Serve(ctx, l); close(done) }()
	t.Cleanup(func() { cancel(); _ = l.Close(); <-done })
	w.seedAccounts(
		accountSeed{name: "alice", role: "admin", host: "alice"},
		accountSeed{name: "bob", role: "member", host: "bob"},
		accountSeed{name: "ops", role: "member", host: "ops"},
	)
}

// OIDCIssuer is the OIDC provider issuer of the world's control service.
const OIDCIssuer = "https://ctl.test"

// Account stores an account holding role ("" = none) and bound to the
// host account host ("" = unbound) directly in ctl.db, as an
// administrator would create it.
type accountSeed struct{ name, role, host string }

func (w *World) seedAccounts(seeds ...accountSeed) {
	w.T.Helper()
	type prepared struct {
		acct ctlport.Account
		role string
	}
	items := make([]prepared, 0, len(seeds))
	for _, s := range seeds {
		a := ctlport.Account{User: s.name, CreatedAt: hostfake.Start.Unix(), UpdatedAt: hostfake.Start.Unix()}
		if s.host != "" {
			u, err := w.Accounts.User(s.host)
			if err != nil {
				w.T.Fatalf("no host user %s", s.host)
			}
			a.HostUser, a.HostUID = u.Name, u.UID
		}
		items = append(items, prepared{acct: a, role: s.role})
	}
	if err := w.CTLDB.Write(context.Background(), func(tx ctlport.Tx) error {
		for _, it := range items {
			if err := tx.PutAccount(it.acct); err != nil {
				return err
			}
			if it.role == "" {
				continue
			}
			if err := tx.PutAccessGrant(ctlport.AccessGrant{
				ID:        "grant-" + it.acct.User + "-" + it.role,
				Account:   it.acct.User,
				Source:    ctlport.GrantRole,
				Role:      it.role,
				CreatedBy: "root",
				CreatedAt: hostfake.Start.Unix(),
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		w.T.Fatal(err)
	}
}

func (w *World) Account(name, role, host string) {
	w.T.Helper()
	w.seedAccounts(accountSeed{name: name, role: role, host: host})
}

// Sync has the control plane read the host agent's events (notifications,
// deleted host users) now; As does it after every call.
func (w *World) Sync() {
	w.T.Helper()
	if err := w.CTL.Feed.Pass(context.Background(), 0); err != nil {
		w.T.Fatalf("daemon events: %v", err)
	}
}

// plainPasswords is a fast test password scheme (the argon2id adapter
// has its own test).
type plainPasswords struct{}

func (plainPasswords) Hash(p string) (string, error) { return "plain:" + p, nil }
func (plainPasswords) Verify(h, p string) bool       { return h == "plain:"+p }

// hosts looks host users up in the fake account database.
type hosts struct{ a *hostfake.Accounts }

func (h hosts) User(name string) (ctlport.HostUser, error) {
	u, err := h.a.User(name)
	return ctlport.HostUser{Name: u.Name, UID: u.UID}, err
}

// ctlPeer resolves every ctl.sock connection as the world's current user.
type ctlPeer struct{ w *World }

func (p ctlPeer) ResolveUID(ctx context.Context, _ uint32) (ctlmodule.Caller, error) {
	return p.w.CTL.Identity.ResolveUID(ctx, p.w.uid.Load())
}

// fixedPeer admits every connection as one peer (the link socket).
// linkAdmission admits the control service's link connections as its
// account: on the TCP link with the CTL link's current certificate (a
// dial reads the current bundle) or worldLinkCertID.
type linkAdmission struct{ w *World }

func (a linkAdmission) Admit(c net.Conn) (net.Conn, access.Peer, error) {
	w := a.w
	p := access.Peer{UID: w.ctlUID, GID: w.ctl.GID}
	switch {
	case w.CTLLink != nil:
		p.Cert = access.Cert{Link: api.ChannelCTL, Serial: w.LinkCA.CurrentSerial(api.ChannelCTL)}
	case w.Opts.TCPLink:
		p.Cert = worldLinkCertID
	}
	return c, p, nil
}

// Sock is the host agent's socket path.
func (w *World) Sock() string { return w.sock }

// LinkSock is the host agent's socket of the control service's link.
func (w *World) LinkSock() string { return w.link }

// CTLSock is the control service's local socket path.
func (w *World) CTLSock() string { return w.ctlSock }

// CTLUser returns the control service's host account.
func (w *World) CTLUser() spi.User { return w.ctl }

// Pass runs one reconcile pass of the control service synchronously.
func (w *World) Pass(ctx context.Context) { w.CTL.Reconcile.Pass(ctx) }

// asUID admits every api.sock connection as the world's current user,
// standing in for the kernel peer credentials of a real client.
type asUID struct{ w *World }

func (a asUID) Admit(c net.Conn) (net.Conn, access.Peer, error) {
	uid := a.w.uid.Load()
	return c, access.Peer{UID: uid, GID: uid}, nil
}

// StartDocker serves a fake Docker engine with st on the host agent's docker
// socket (closed at the test's end) and waits until the host agent probes
// it ready.
func (w *World) StartDocker(st fakedocker.State, o fakedocker.Options) *fakedocker.Engine {
	w.T.Helper()
	e, err := fakedocker.Serve(w.DockerSocket, st, o)
	if err != nil {
		w.T.Fatal(err)
	}
	w.Docker = e
	w.T.Cleanup(func() { _ = e.Close() })
	return e
}

// Stop stops the host agent (idempotent).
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
	if serr := w.CTL.Feed.Pass(context.Background(), 0); serr != nil && w.stop != nil {
		w.T.Fatalf("daemon events: %v", serr)
	}
	w.uid.Store(uid)
	c, err := apiclient.Dial(w.ctlSock)
	if err != nil {
		w.T.Fatal(err)
	}
	defer c.Close()
	err = c.Call(op, params, out)
	if serr := w.CTL.Feed.Pass(context.Background(), 0); serr != nil && w.stop != nil {
		w.T.Fatalf("daemon events: %v", serr)
	}
	return err
}

// Follow starts a stream of op as the named user and returns its first
// message, the later ones and, once it ends, its error; it returns after
// the first message (the caller is resolved by then), so other calls can
// go on while the stream stays open.
func (w *World) Follow(user string, op api.Op, params any) (json.RawMessage, <-chan json.RawMessage, <-chan error) {
	w.T.Helper()
	u, err := w.Accounts.User(user)
	if err != nil {
		w.T.Fatalf("no user %s", user)
	}
	w.call.Lock()
	defer w.call.Unlock()
	w.uid.Store(u.UID)
	c, err := apiclient.Dial(w.ctlSock)
	if err != nil {
		w.T.Fatal(err)
	}
	w.T.Cleanup(func() { c.Close() })
	msgs, done := make(chan json.RawMessage, 1024), make(chan error, 1)
	go func() {
		done <- c.Stream(op, params, func(raw json.RawMessage, _ bool) error {
			msgs <- raw
			return nil
		})
	}()
	var first json.RawMessage
	select {
	case first = <-msgs:
	case err := <-done:
		w.T.Fatalf("%s ended at once: %v", op, err)
	case <-time.After(10 * time.Second):
		w.T.Fatalf("%s sent nothing", op)
	}
	return first, msgs, done
}

// Session runs a session operation (api.Spec.Session) as user on a
// ctl.sock connection of its own: source gives the input, fn takes each
// response (apiclient.SessionAs).
func (w *World) Session(user string, op api.Op, params any, source func() (api.SessionInput, error), fn func(raw json.RawMessage, more bool) error) error {
	w.T.Helper()
	u, err := w.Accounts.User(user)
	if err != nil {
		w.T.Fatalf("no user %s", user)
	}
	w.call.Lock()
	defer w.call.Unlock()
	w.uid.Store(u.UID)
	c, err := apiclient.Dial(w.ctlSock)
	if err != nil {
		w.T.Fatal(err)
	}
	defer c.Close()
	return c.SessionAs(apiclient.Envelope{}, op, params, source, fn)
}

// Daemon calls op on the host agent's own socket as local root (the machine
// side: what root's CLI sends to api.sock directly).
func (w *World) Daemon(op api.Op, params, out any) error {
	w.T.Helper()
	w.call.Lock()
	defer w.call.Unlock()
	w.uid.Store(0)
	c, err := apiclient.Dial(w.sock)
	if err != nil {
		w.T.Fatal(err)
	}
	defer c.Close()
	return c.Call(op, params, out)
}

// AsWith calls op on the host agent's socket as user with an envelope
// (acting): it stands in for the control service's link.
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

// Permit has admin alice give role (created if missing) a rule naming
// the operations on plain services, as its next version. Role "bob" is a
// convenience: bob is given it (on top of user).
func (w *World) Permit(role string, ops ...string) {
	w.T.Helper()
	plainTrue := "true"
	rule := api.RoleRule{
		Effect: "allow",
		Ops:    ops,
		When: []api.Cond{
			{Eq: &api.Cmp{Left: api.Expr{Ref: "resource.plain"}, Right: api.Expr{Str: &plainTrue}}},
		},
		Fields: api.AllFields(),
	}
	var cur api.AccessRoleResult
	if err := w.As("alice", api.OpAccessRoleShow, api.NameParams{Name: role}, &cur); Code(err) == api.CodeNotFound {
		w.Must("alice", api.OpAccessRoleCreate, api.AccessRoleParams{Name: role, Note: "test", Rules: []api.RoleRule{rule}}, nil)
	} else {
		w.Must("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: role, ExpectVersion: cur.Role.Version, Rules: append(cur.Current.Rules, rule)}, nil)
	}
	if role == "bob" {
		if err := w.As("root", api.OpAccessGrantCreate, api.AccessGrantCreateParams{Account: "bob", Source: ctlport.GrantRole, Role: "bob"}, nil); err != nil && Code(err) != api.CodeConflict {
			w.T.Fatal(err)
		}
	}
}

// CTLAudit lists the control plane's audit records (its decisions:
// every request through ctl.sock).
func (w *World) CTLAudit() []ctlaudit.Record {
	w.T.Helper()
	rs, err := w.CTL.Audit.List(context.Background(), 0, 0)
	if err != nil {
		w.T.Fatal(err)
	}
	return rs
}

func (w *World) StartKube(st fakekube.State) *fakekube.Server {
	w.T.Helper()
	s, err := fakekube.Serve(w.Kubeconfig, st)
	if err != nil {
		w.T.Fatal(err)
	}
	w.Kube = s
	w.T.Cleanup(s.Close)
	return s
}

// Stop stops the host agent (idempotent).

func worldBlobFactory(clk clock.Clock, idGen ids.IDs) *blobstore.Factory {
	return blobstore.NewFactory(clk, map[dbackup.TargetKind]blobstore.Opener{
		dbackup.TargetFilesystem: func(_ context.Context, tg dbackup.Target, _ []byte) (ctlport.BlobStore, error) {
			cfg, err := dbackup.ParseFilesystemConfig(tg.ConfigJSON)
			if err != nil {
				return nil, err
			}
			return filesystem.Open(cfg, idGen)
		},
	}, nil)
}
