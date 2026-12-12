package main

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path"

	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/argon2id"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/backend"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/backend/nohup"
	systemdbackend "github.com/A1rcreach/AirCLI-CTL/internal/adapter/backend/systemd"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/caddy"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/channel/email"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/docker"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/dpkg"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/file"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/journald"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/linkkey"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/passwd"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/privdrop"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/proc"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/signkey"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sshd"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sshkeygen"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/systemdbus"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/systemdcreds"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/treescan"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/treewatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/unitfile"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	gatewayapp "github.com/A1rcreach/AirCLI-CTL/internal/app/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/install"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/system"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/daemon"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	dgateway "github.com/A1rcreach/AirCLI-CTL/internal/domain/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
)

func daemonCmd() *cobra.Command {
	var listen, config string
	c := &cobra.Command{Use: "daemon", Short: "run airctld (started by systemd)", Hidden: true, Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return runDaemon(config, listen) }}
	c.Flags().StringVar(&listen, "listen", "", "listen on this socket path instead of socket activation")
	c.Flags().StringVar(&config, "config", install.ConfigPath, "configuration file")
	_ = c.Flags().MarkHidden("config")
	return c
}

// app is the wired daemon.
type app struct {
	server *daemon.Server
	core   *wiring.App
	units  *systemdbus.Manager
	db     *sqlite.DB
	link   *linkkey.Keys
	remote *linkkey.Keys
	peer   access.Peer
}

func wire(cfg install.Config, log *slog.Logger) (*app, error) {
	clk := clock.System{}
	gen := ids.Random{Clock: clk}
	l := layout.Layout{Root: cfg.Root}
	allowed := []string{cfg.Root, cfg.UnitDir, cfg.SshdConfig, "/etc/sudoers.d"}
	if cfg.Gateway != nil {
		allowed = append(allowed, path.Dir(cfg.Gateway.Config))
	}
	fs := &file.Root{Allowed: allowed}
	for _, d := range []string{l.OpBackups(), l.Keys(), l.Scratch(), l.Secrets()} {
		if err := fs.EnsureDir(d, layout.StateMode, 0, 0); err != nil {
			return nil, err
		}
	}
	db, err := sqlite.Open(l.DB(), sqlite.Seed{
		Role: install.OperatorRole,
		Ops:  install.OperatorOps,
		Now:  clk.Now().Unix(),
	})
	if err != nil {
		return nil, err
	}
	chans, err := channels(cfg.NotifyChannels)
	if err != nil {
		db.Close()
		return nil, err
	}
	dlg, err := delegation(cfg)
	if err != nil {
		db.Close()
		return nil, err
	}
	units, err := systemdbus.Dial(cfg.Bus)
	if err != nil {
		db.Close()
		return nil, err
	}
	proc := proc.New("")
	dock := &docker.CLI{Binary: "/usr/bin/docker"}
	backends := backend.NewRegistry(
		&systemdbackend.Backend{Units: units, UnitFiles: &unitfile.Store{UnitDir: cfg.UnitDir, ScratchDir: l.Scratch(), IDs: gen}},
		&nohup.Backend{Root: cfg.Root},
	)
	creds := &systemdcreds.SystemdCreds{Binary: "/usr/bin/systemd-creds"}
	deps := wiring.Deps{
		Layout: l, OpsUser: cfg.OpsUser, OpsGroup: cfg.OpsGroup, Clock: clk, IDs: gen, Log: log,
		Store: db, Files: fs, Units: units, Backends: backends,
		Accounts:   &passwd.System{},
		Dropped:    &privdrop.Dropper{Self: "/proc/self/exe"},
		KeyGen:     &sshkeygen.SSHKeygen{Binary: "/usr/bin/ssh-keygen"},
		Ports:      proc,
		Procs:      proc,
		Containers: dock,
		Mounts:     dock,
		Watcher:    treewatch.Watcher{},
		Scanner:    treescan.Scanner{},
		Packages:   &dpkg.Query{Binary: "/usr/bin/dpkg-query"},
		Anchor:     &journald.Anchor{},
		Sshd:       &sshd.Sshd{Binary: cfg.SshdBinary, ConfigDir: cfg.SshdConfig},
		SshUnit:    cfg.SshUnit, AptGet: cfg.AptGet,
		Creds: creds, Unsealer: creds, SigningKeys: signkey.Generator{}, OIDC: oidcSetting(cfg), CTLUnit: ctlUnit(cfg),
		CredExec:  install.BinLink,
		Channels:  chans,
		Passwords: argon2id.New(gen), Delegation: dlg, WebReadOnly: cfg.Web != nil && *cfg.Web.ReadOnly,
	}
	// the watch lives as long as the process
	keys, peer, err := linkKeys(context.Background(), cfg, gen, log)
	if err != nil {
		return nil, err
	}
	remote, err := remoteKeys(context.Background(), cfg, gen, log)
	if err != nil {
		return nil, err
	}
	deps.Links = map[string]port.LinkKeys{}
	if keys != nil {
		deps.Links[api.LinkCTL] = keys
	}
	if remote != nil {
		deps.Links[api.LinkRemote] = remote
	}
	deps.SystemSettings = systemSettings(cfg)
	if g := cfg.Gateway; g != nil {
		deps.GatewayRuntime = &caddy.Runtime{Admin: g.AdminSocket, Config: g.Config, Files: fs}
		deps.Gateway = gatewayapp.Settings{Console: dgateway.Console{Socket: g.ConsoleSocket, Addr: g.ConsoleAddr}, Unit: g.Unit}
	}
	a, err := wiring.Build(deps)
	if err != nil {
		units.Close()
		db.Close()
		return nil, err
	}
	srv := &daemon.Server{Dispatcher: a.Dispatcher, Log: log, Clock: clk}
	return &app{server: srv, core: a, units: units, db: db, link: keys, remote: remote, peer: peer}, nil
}

func runDaemon(configPath, listen string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("airctl daemon must run as root")
	}
	syscall.Umask(0o077)
	cfg, err := install.LoadConfig(&file.Root{}, configPath)
	if err != nil {
		return err
	}
	log := newLogger(cfg.Log)
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return err
	}
	l := layout.Layout{Root: cfg.Root}
	if err := system.SelfCheck(&file.Root{}, l, exe, configPath); err != nil {
		_ = daemon.Notify("STATUS=self-check failed: " + err.Error())
		return err
	}
	a, err := wire(cfg, log)
	if err != nil {
		return err
	}
	defer a.db.Close()
	defer a.units.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := a.core.Scheduler.Recover(ctx); err != nil {
		return err
	}
	a.core.Scheduler.Start(ctx, cfg.ReconcileEvery())
	var ln *net.UnixListener
	if listen != "" {
		ln, err = daemon.Listen(listen, 0o666)
	} else {
		ln, err = daemon.ActivatedListener()
	}
	if err != nil {
		return err
	}
	_ = daemon.Notify("READY=1\nSTATUS=serving")
	every, err := daemon.StartWatchdog(ctx)
	if err != nil {
		return err
	}
	if every > 0 {
		log.Info("watchdog heartbeat", "every", every.String())
	}
	log.Info("airctld serving", "version", version, "root", cfg.Root)
	if err := serveLink(ctx, a, cfg, a.link, a.peer, log); err != nil {
		return err
	}
	if err := serveRemote(ctx, a, cfg, log); err != nil {
		return err
	}
	err = a.server.Serve(ctx, ln, daemon.PeerCredAdmission{})
	_ = daemon.Notify("STOPPING=1")
	return err
}

// newLogger is the daemon's structured log: JSON records on stderr
// (journald keeps them per unit), at the configured level, each carrying
// the request id of the context it was logged with.
func newLogger(c install.LogConfig) *slog.Logger {
	h := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: install.LogLevels[c.Level]})
	return slog.New(module.LogHandler(h))
}

func privdropCmd() *cobra.Command {
	return &cobra.Command{Use: privdrop.Command, Hidden: true, DisableFlagParsing: true,
		Run: func(_ *cobra.Command, args []string) {
			os.Exit(privdrop.Main(args, os.Stdin, os.Stdout, os.Stderr))
		}}
}

// channels builds the enabled notification channels. The inbox is always
// on; email has a slot but no implementation and is refused.
func channels(names []string) ([]port.NotifyChannel, error) {
	var out []port.NotifyChannel
	for _, n := range names {
		switch n {
		case email.Channel{}.ID():
			return nil, fmt.Errorf("notify channel %q: email channel not implemented", n)
		default:
			return nil, fmt.Errorf("notify channel %q: unknown", n)
		}
	}
	return out, nil
}

// ctlUnit is the CTL service's unit ("" without a web section).
func ctlUnit(cfg install.Config) string {
	if cfg.Web == nil {
		return ""
	}
	return cfg.Web.CTLUnit
}

// oidcSetting is the OIDC provider setting of the web section.
func oidcSetting(cfg install.Config) identity.OIDC {
	if cfg.Web == nil {
		return identity.OIDC{}
	}
	return identity.OIDC{Issuer: cfg.Web.OIDCIssuer}
}

// delegation is the identity module's delegation setting from the web
// section (zero: delegation off): the CTL service's host account and the
// session lifetime, and the remote CLI session lifetime.
func delegation(cfg install.Config) (identity.Delegation, error) {
	var d identity.Delegation
	if cfg.RemoteCLI != nil {
		d.RemoteTTL = time.Duration(cfg.RemoteCLI.SessionTTL) * time.Second
	}
	if cfg.Web == nil {
		return d, nil
	}
	u, err := (&passwd.System{}).User(cfg.Web.DelegateUser)
	if err != nil {
		return d, fmt.Errorf("web.delegate_user: %w", err)
	}
	d.UID, d.User, d.TTL = u.UID, u.Name, time.Duration(cfg.Web.SessionTTL)*time.Second
	return d, nil
}

// serveRemote serves the remote CLI listener: loopback only (remote
// hosts reach it through an SSH tunnel), every connection admitted by
// the hot-reloaded remote link key (see remoteKeys) and resolved as
// access.RemoteCLI, which may only sign accounts in and present their
// session tokens.
func serveRemote(ctx context.Context, a *app, cfg install.Config, log *slog.Logger) error {
	if a.remote == nil {
		return nil
	}
	tl, err := net.Listen("tcp", cfg.RemoteCLI.Listen)
	if err != nil {
		return err
	}
	adm := daemon.SharedSecretAdmission{Keys: a.remote.Ring, Peer: access.Peer{UID: remoteUID, Link: access.RemoteCLI}, Clock: clock.System{}}
	go func() {
		if err := a.server.Serve(ctx, tl, adm); err != nil {
			log.Error("remote cli listener", "err", err)
		}
	}()
	return nil
}

// remoteUID stands for remote CLI connections in the audit and the
// per-uid connection limit (no host account has it).
const remoteUID = 1<<32 - 2

// linkKeys opens the link key when the web section chooses the TCP link:
// owned by root, group of the CTL service account, mode 0640 at most;
// the same rule both ends apply. Rotation writes it the same way.
func linkKeys(ctx context.Context, cfg install.Config, ids port.IDs, log *slog.Logger) (*linkkey.Keys, access.Peer, error) {
	if cfg.Web == nil || cfg.Web.Link.Mode != install.LinkTCP {
		return nil, access.Peer{}, nil
	}
	u, err := (&passwd.System{}).User(cfg.Web.DelegateUser)
	if err != nil {
		return nil, access.Peer{}, fmt.Errorf("web.delegate_user: %w", err)
	}
	ring, err := openKeys(ctx, cfg.Web.Link.KeyFile, u.GID, linkKeyMode, log)
	if err != nil {
		return nil, access.Peer{}, fmt.Errorf("web.link.key_file: %w", err)
	}
	return &linkkey.Keys{Ring: ring, Path: cfg.Web.Link.KeyFile, UID: 0, GID: int(u.GID), Mode: linkKeyMode, IDs: ids},
		access.Peer{UID: u.UID, GID: u.GID}, nil
}

// remoteKeys opens the remote CLI's link key when remote_cli is
// configured: root:root, mode 0600 at most (only the daemon reads it).
// It is a link key like the CTL service's: the same status and rotation
// (system.link.* with link "remote").
func remoteKeys(ctx context.Context, cfg install.Config, ids port.IDs, log *slog.Logger) (*linkkey.Keys, error) {
	if cfg.RemoteCLI == nil {
		return nil, nil
	}
	ring, err := openKeys(ctx, cfg.RemoteCLI.KeyFile, 0, remoteKeyMode, log)
	if err != nil {
		return nil, fmt.Errorf("remote_cli.key_file: %w", err)
	}
	return &linkkey.Keys{Ring: ring, Path: cfg.RemoteCLI.KeyFile, UID: 0, GID: 0, Mode: remoteKeyMode, IDs: ids}, nil
}

// linkKeyMode is the widest mode the CTL link's key file may have,
// remoteKeyMode the remote CLI link's.
const (
	linkKeyMode   = 0o640
	remoteKeyMode = 0o600
)

// systemSettings is the System section's configured part.
func systemSettings(cfg install.Config) api.SystemSettingsResult {
	s := api.SystemSettingsResult{Daemon: api.DaemonSettings{Root: cfg.Root, Socket: cfg.Socket, UnitDir: cfg.UnitDir,
		ReconcileIntervalSeconds: cfg.ReconcileInterval}}
	if r := cfg.RemoteCLI; r != nil {
		s.Daemon.RemoteCLIListen, s.Daemon.RemoteCLISessionTTL = r.Listen, r.SessionTTL
	}
	if w := cfg.Web; w != nil {
		s.CTL = api.CTLSettings{Configured: true, Unit: w.CTLUnit, DelegateUser: w.DelegateUser, SessionTTLSeconds: w.SessionTTL,
			ReadOnly: *w.ReadOnly, LinkMode: w.Link.Mode, LinkListen: w.Link.Listen, OIDCIssuer: w.OIDCIssuer}
	}
	return s
}

// openKeys loads a link key file (root:gid, at most mode) and hot-reloads
// it through inotify, logging every reload.
func openKeys(ctx context.Context, path string, gid uint32, mode fs.FileMode, log *slog.Logger) (*keyring.Ring, error) {
	ring, err := keyring.Open(path, keyring.Policy{UID: 0, GID: int64(gid), Mode: mode}, clock.System{}.Now)
	if err != nil {
		return nil, err
	}
	err = ring.Watch(ctx, func(err error) {
		if err != nil {
			log.Error("link key reload refused", "file", path, "err", err)
			return
		}
		cur, prev, _ := ring.Versions()
		log.Info("link key reloaded", "file", path, "version", cur, "previous", prev)
	})
	return ring, err
}

// serveLink serves the TCP link of the CTL service: loopback only, every
// connection admitted by the hot-reloaded link key and counted as peer.
func serveLink(ctx context.Context, a *app, cfg install.Config, keys *linkkey.Keys, peer access.Peer, log *slog.Logger) error {
	if keys == nil {
		return nil
	}
	tl, err := net.Listen("tcp", cfg.Web.Link.Listen)
	if err != nil {
		return err
	}
	adm := daemon.SharedSecretAdmission{Keys: keys.Ring, Peer: peer, Clock: clock.System{}}
	go func() {
		if err := a.server.Serve(ctx, tl, adm); err != nil {
			log.Error("ctl link", "err", err)
		}
	}()
	return nil
}
