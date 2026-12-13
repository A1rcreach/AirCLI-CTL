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

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/backend"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/backend/nohup"
	systemdbackend "github.com/A1rcreach/AirCLI-CTL/internal/adapter/backend/systemd"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/caddy"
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
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sshd"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sshkeygen"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/systemdbus"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/systemdcreds"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/treescan"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/treewatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/unitfile"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/install"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/linkca"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/system"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/daemon"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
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
	link   *linkEnd
	remote *remoteEnd
}

func wire(cfg install.Config, log *slog.Logger) (*app, error) {
	clk := clock.System{}
	gen := ids.Random{Clock: clk}
	l := layout.Layout{Root: cfg.Root}
	allowed := []string{cfg.Root, cfg.UnitDir, cfg.SshdConfig, "/etc/sudoers.d"}
	if cfg.Gateway != nil {
		// the startup file's directory and the certs/ the daemon places in
		// the gateway's runtime directory (not the rest of it)
		allowed = append(allowed, path.Dir(cfg.Gateway.Config), cfg.Gateway.Spec().CertDir())
	}
	// the bundles the link CA issues: exactly these files under /etc/airctl
	if w := cfg.Web; w != nil && w.Link.CertFile != "" {
		allowed = append(allowed, w.Link.CertFile)
	}
	if r := cfg.RemoteCLI; r != nil && r.CertFile != "" {
		allowed = append(allowed, r.CertFile)
	}
	fs := &file.Root{Allowed: allowed}
	for _, d := range []string{l.OpBackups(), l.Keys(), l.Scratch(), l.Secrets()} {
		if err := fs.EnsureDir(d, layout.StateMode, 0, 0); err != nil {
			return nil, err
		}
	}
	db, err := sqlite.Open(l.DB())
	if err != nil {
		return nil, err
	}
	ctlUID, ctlUser, err := ctlAccount(cfg)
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
	unitFiles := &unitfile.Store{UnitDir: cfg.UnitDir, ScratchDir: l.Scratch(), IDs: gen}
	backends := backend.NewRegistry(
		&systemdbackend.Backend{Units: units, UnitFiles: unitFiles},
		&nohup.Backend{Root: cfg.Root},
	)
	creds := &systemdcreds.SystemdCreds{Binary: "/usr/bin/systemd-creds"}
	deps := wiring.Deps{
		Layout: l, OpsUser: cfg.OpsUser, OpsGroup: cfg.OpsGroup, PrivilegedServices: cfg.PrivilegedServices, Clock: clk, IDs: gen, Log: log,
		Store: db, Files: fs, Units: units, Backends: backends, UnitFiles: unitFiles,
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
		Sink:       &journald.Sink{},
		Sshd:       &sshd.Sshd{Binary: cfg.SshdBinary, ConfigDir: cfg.SshdConfig},
		SshUnit:    cfg.SshUnit, AptGet: cfg.AptGet,
		Creds: creds, CTLUnit: ctlUnit(cfg), MasterKeyDropIn: install.MasterKeyDropIn(cfg), DaemonUnit: install.ServiceUnit,
		CredExec: install.BinLink,
		CTLUID:   ctlUID, CTLUser: ctlUser, DaemonSettings: daemonSettings(cfg),
	}
	// the watch lives as long as the process
	ca, err := openCA(context.Background(), cfg, fs, creds, l, gen)
	if err != nil {
		return nil, err
	}
	deps.LinkCA = ca
	link, err := linkKeys(context.Background(), cfg, ca, gen, log)
	if err != nil {
		return nil, err
	}
	remote, err := remoteKeys(context.Background(), cfg, ca, gen, log)
	if err != nil {
		return nil, err
	}
	deps.Links = map[string]spi.LinkKeys{}
	if link != nil {
		deps.Links[api.LinkCTL] = link.keys
	}
	if remote != nil {
		deps.Links[api.LinkRemote] = remote.keys
	}
	if g := cfg.Gateway; g != nil {
		if err := install.CheckGatewayProgram(fs, g.Program); err != nil {
			units.Close()
			db.Close()
			return nil, err
		}
		deps.GatewayRuntime = &caddy.Runtime{Admin: g.AdminSocket, Config: g.Config, Files: fs}
		spec := g.Spec()
		deps.Gateway = &spec
	}
	a, err := wiring.Build(deps)
	if err != nil {
		units.Close()
		db.Close()
		return nil, err
	}
	srv := &daemon.Server{Dispatcher: a.Dispatcher, Log: log, Clock: clk}
	return &app{server: srv, core: a, units: units, db: db, link: link, remote: remote}, nil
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
	a.core.Scheduler.Start(ctx)
	// the last exec_log records reach journald at shutdown (before the
	// database closes: deferred calls run in reverse)
	defer a.core.Scheduler.Flush(context.WithoutCancel(ctx))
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
	if err := serveLink(ctx, a, cfg, log); err != nil {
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

// ctlUnit is the CTL service's unit ("" without a web section).
func ctlUnit(cfg install.Config) string {
	if cfg.Web == nil {
		return ""
	}
	return cfg.Web.CTLUnit
}

// ctlAccount is the CTL service's host account (web.delegate_user): its
// link is the daemon's only caller besides local root.
func ctlAccount(cfg install.Config) (uint32, string, error) {
	if cfg.Web == nil {
		return 0, "", nil
	}
	u, err := (&passwd.System{}).User(cfg.Web.DelegateUser)
	if err != nil {
		return 0, "", fmt.Errorf("web.delegate_user: %w", err)
	}
	return u.UID, u.Name, nil
}

// linkEnd is the daemon's end of the CTL service's TCP link: its
// credential (rotated by system.link.rotate ctl), how a connection is
// admitted, and what keeps it fresh (mutual TLS: the certificate's
// renewals).
type linkEnd struct {
	keys  spi.LinkKeys
	admit daemon.Admission
	run   func(ctx context.Context)
}

// linkKeys opens the CTL link's credential when the web section chooses
// the TCP link. shared_secret: the link key file, owned by root, group of
// the CTL service account, mode 0640 at most, hot-reloaded; mutual_tls:
// the daemon's link CA (<state>/linkca) issues the CTL service's bundle
// (root:<CTL group> 0640) when it has none or it nears expiry, and admits
// by the TLS handshake.
func linkKeys(ctx context.Context, cfg install.Config, ca *linkca.CA, ids port.IDs, log *slog.Logger) (*linkEnd, error) {
	if cfg.Web == nil || cfg.Web.Link.Mode != install.LinkTCP {
		return nil, nil
	}
	u, err := (&passwd.System{}).User(cfg.Web.DelegateUser)
	if err != nil {
		return nil, fmt.Errorf("web.delegate_user: %w", err)
	}
	peer := access.Peer{UID: u.UID, GID: u.GID}
	if cfg.Web.Link.Trust == install.TrustMutualTLS {
		link := &linkca.Link{CA: ca, Name: api.LinkCTL, File: cfg.Web.Link.CertFile, GID: int(u.GID)}
		if err := link.Ensure(); err != nil {
			return nil, fmt.Errorf("web.link.cert_file: %w", err)
		}
		return &linkEnd{keys: link, admit: daemon.MutualTLSAdmission{Config: ca.ServerConfig(api.LinkCTL), Peer: peer, Clock: clock.System{}},
			run: func(ctx context.Context) {
				link.Renewals(ctx, func(err error) { log.Error("ctl link certificate renewal", "err", err) })
			}}, nil
	}
	ring, err := openKeys(ctx, cfg.Web.Link.KeyFile, u.GID, linkKeyMode, log)
	if err != nil {
		return nil, fmt.Errorf("web.link.key_file: %w", err)
	}
	return &linkEnd{keys: &linkkey.Keys{Ring: ring, Path: cfg.Web.Link.KeyFile, UID: 0, GID: int(u.GID), Mode: linkKeyMode, IDs: ids},
		admit: daemon.SharedSecretAdmission{Keys: ring, Peer: peer, Clock: clock.System{}}, run: func(context.Context) {}}, nil
}

// openCA opens the daemon's link CA (<state>/linkca) when a link or the
// remote CLI entry chooses mutual_tls (nil otherwise).
func openCA(ctx context.Context, cfg install.Config, fs spi.Files, creds spi.Creds, l layout.Layout, ids port.IDs) (*linkca.CA, error) {
	mtls := cfg.Web != nil && cfg.Web.Link.Mode == install.LinkTCP && cfg.Web.Link.Trust == install.TrustMutualTLS
	if r := cfg.RemoteCLI; r != nil && r.Trust == install.TrustMutualTLS {
		mtls = true
	}
	if !mtls {
		return nil, nil
	}
	ca := &linkca.CA{Creds: creds, Files: fs, Clock: clock.System{}, IDs: ids, Dir: l.LinkCA()}
	if err := ca.Open(ctx); err != nil {
		return nil, fmt.Errorf("link CA: %w", err)
	}
	return ca, nil
}

// remoteEnd is the remote CLI entry's credential as the daemon keeps it.
type remoteEnd struct {
	keys spi.LinkKeys
	run  func(ctx context.Context)
}

// remoteKeys opens the remote CLI entry's credential when remote_cli is
// configured, root:<CTL service group>, mode 0640 at most (the CTL
// service, which runs the entry, reads it): the link key file
// (shared_secret), or the entry's server bundle the link CA issues and
// renews (mutual_tls). The daemon keeps it like the CTL link's: the same
// status and rotation (system.link.* with link "remote").
func remoteKeys(ctx context.Context, cfg install.Config, ca *linkca.CA, ids port.IDs, log *slog.Logger) (*remoteEnd, error) {
	if cfg.RemoteCLI == nil {
		return nil, nil
	}
	u, err := (&passwd.System{}).User(cfg.Web.DelegateUser)
	if err != nil {
		return nil, fmt.Errorf("web.delegate_user: %w", err)
	}
	if cfg.RemoteCLI.Trust == install.TrustMutualTLS {
		link := &linkca.Link{CA: ca, Name: api.LinkRemote, File: cfg.RemoteCLI.CertFile, GID: int(u.GID), Server: true, ServerName: api.RemoteServerName}
		if err := link.Ensure(); err != nil {
			return nil, fmt.Errorf("remote_cli.cert_file: %w", err)
		}
		return &remoteEnd{keys: link, run: func(ctx context.Context) {
			link.Renewals(ctx, func(err error) { log.Error("remote CLI entry certificate renewal", "err", err) })
		}}, nil
	}
	ring, err := openKeys(ctx, cfg.RemoteCLI.KeyFile, u.GID, linkKeyMode, log)
	if err != nil {
		return nil, fmt.Errorf("remote_cli.key_file: %w", err)
	}
	return &remoteEnd{keys: &linkkey.Keys{Ring: ring, Path: cfg.RemoteCLI.KeyFile, UID: 0, GID: int(u.GID), Mode: linkKeyMode, IDs: ids}, run: func(context.Context) {}}, nil
}

// linkKeyMode is the widest mode a link key file (the CTL link's, the
// remote CLI entry's) may have.
const linkKeyMode = 0o640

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

// serveLink serves the TCP link of the CTL service (loopback with the
// shared secret, any address with mutual TLS), every connection admitted
// by the link's strategy and counted as the CTL service.
func serveLink(ctx context.Context, a *app, cfg install.Config, log *slog.Logger) error {
	if a.remote != nil {
		go a.remote.run(ctx)
	}
	if a.link == nil {
		return nil
	}
	tl, err := net.Listen("tcp", cfg.Web.Link.Listen)
	if err != nil {
		return err
	}
	go a.link.run(ctx)
	go func() {
		if err := a.server.Serve(ctx, tl, a.link.admit); err != nil {
			log.Error("ctl link", "err", err)
		}
	}()
	return nil
}

// daemonSettings are the daemon's configured settings.
func daemonSettings(cfg install.Config) api.DaemonSettings {
	s := api.DaemonSettings{Root: cfg.Root, Socket: cfg.Socket, UnitDir: cfg.UnitDir}
	if w := cfg.Web; w != nil {
		s.CTLUnit, s.CTLUser = w.CTLUnit, w.DelegateUser
	}
	return s
}
