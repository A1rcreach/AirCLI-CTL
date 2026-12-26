package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sdnotify"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	dsshd "github.com/A1rcreach/AirCLI-CTL/internal/sshdconf"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/install"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/linkca"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/system"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/wiring"
	"github.com/A1rcreach/AirCLI-CTL/internal/daemon"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/creds"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/docker"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/files"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/fswatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/journald"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/kube"
	hostmetrics "github.com/A1rcreach/AirCLI-CTL/internal/host/metrics"
	metricsprobes "github.com/A1rcreach/AirCLI-CTL/internal/host/metrics/probes"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/packages"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/passwd"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/proc"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/sshd"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/sshkeygen"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/systemd"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/useras"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

func daemonCmd() *cobra.Command {
	var listen, config string
	c := &cobra.Command{Use: "daemon", Short: "run airctld (started by systemd)", Hidden: true, Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return runDaemon(config, listen) }}
	c.Flags().StringVar(&listen, "listen", "", "listen on this socket path instead of socket activation")
	c.Flags().StringVar(&config, "config", installLayout().Config(), "configuration file")
	_ = c.Flags().MarkHidden("config")
	return c
}

// app is the wired daemon.
type app struct {
	server *daemon.Server
	core   *wiring.App
	units  *systemd.Manager
	db     *sqlite.DB
	link   *linkEnd
	remote *remoteEnd
}

func wire(cfg install.Config, log *slog.Logger) (*app, error) {
	clk := clock.System{}
	gen := ids.Random{Clock: clk}
	l := layout.Layout{Root: cfg.Root}
	allowed := []string{cfg.Root, cfg.UnitDir, cfg.SshdConfig, "/etc/sudoers.d"}
	if cfg.Placement != nil {
		// the placement root only (not the rest of its runtime directory)
		allowed = append(allowed, cfg.Placement.Root)
	}
	// the bundles the link CA issues: exactly these files under <root>/.airctl/secrets/channels
	if w := cfg.Web; w != nil && w.Channel.CertFile != "" {
		allowed = append(allowed, w.Channel.CertFile)
	}
	if r := cfg.RemoteCLI; r != nil && r.CertFile != "" {
		allowed = append(allowed, r.CertFile)
	}
	fs := &files.Root{Allowed: allowed}
	// root's own directories of the tree (admin install makes all of it;
	// one removed since comes back, the others are install's to fix)
	for _, d := range l.Tree() {
		if d.Owner == layout.Root && d.Group == layout.Root {
			if err := fs.EnsureDir(d.Path, d.Mode, 0, 0); err != nil {
				return nil, err
			}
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
	units, err := systemd.Dial(cfg.Bus)
	if err != nil {
		db.Close()
		return nil, err
	}
	proc := proc.New("")
	unitFiles := &systemd.Store{UnitDir: cfg.UnitDir, ScratchDir: l.Tmp(), IDs: gen,
		Base: func(unit string) []byte { return machine.BaseUnit(unit, systemd.DropIn) }, IsBase: machine.IsBaseUnit}
	backends, err := spi.NewBackendSet(
		&systemd.Backend{Units: units, UnitFiles: unitFiles, Protected: cfg.ProtectedUnits(), Clock: clk},
		&docker.Backend{Socket: cfg.Runtimes.Docker.Socket, EngineUnit: cfg.Runtimes.Docker.EngineUnit, SocketUnit: cfg.Runtimes.Docker.SocketUnit,
			DaemonJSON: cfg.Runtimes.Docker.DaemonJSON, Units: units, Files: fs, Clock: clk, Archives: l.ServiceBackups()},
		&kube.Backend{Kubeconfig: cfg.Runtimes.Kube.Kubeconfig, Namespaces: cfg.Runtimes.Kube.Namespaces, AllowRemote: cfg.Runtimes.Kube.AllowRemote, Clock: clk},
	)
	if err != nil {
		db.Close()
		return nil, err
	}
	creds := &creds.SystemdCreds{Binary: "/usr/bin/systemd-creds"}
	metricsSampler := hostmetrics.NewAgent(clk)
	metricsSampler.Probes = &metricsprobes.Collector{
		Clock:        clk,
		Units:        units,
		DockerSocket: cfg.Runtimes.Docker.Socket,
	}
	deps := wiring.Deps{
		Layout: l, OpsUser: cfg.OpsUser, OpsGroup: cfg.OpsGroup, PrivilegedServices: cfg.PrivilegedServices, Clock: clk, IDs: gen, Log: log,
		Store: db, Files: fs, Units: units, Backends: backends, UnitFiles: unitFiles,
		Accounts: &passwd.System{},
		Dropped:  &useras.Dropper{Self: "/proc/self/exe"},
		KeyGen:   &sshkeygen.SSHKeygen{Binary: "/usr/bin/ssh-keygen"},
		Ports:    proc,
		Procs:    proc,
		Signal:   proc,
		Watcher:  fswatch.Watcher{},
		Scanner:  fswatch.Scanner{},
		Packages: &packages.Query{Binary: "/usr/bin/dpkg-query"},
		Sink:     &journald.Sink{},
		Sshd:     &sshd.Sshd{Binary: cfg.SshdBinary, ConfigDir: cfg.SshdConfig, DropIn: dsshd.DropInName},
		SshUnit:  cfg.SshUnit, AptGet: cfg.AptGet,
		Creds: creds, ControlUnit: ctlUnit(cfg), MasterKeyDropIn: install.MasterKeyDropIn(cfg), DaemonUnit: cfg.Units.Agent,
		AgentSocket: cfg.Units.AgentSocket, GatewayHTTPSocket: cfg.Units.GatewayHTTP, GatewayHTTPSSocket: cfg.Units.GatewayHTTPS,
		CredExec: layout.BinLink,
		CTLUID:   ctlUID, CTLUser: ctlUser, AgentSettings: daemonSettings(cfg),
		Metrics: metricsSampler, ProcessTop: metricsSampler,
	}
	// the watch lives as long as the process
	ca, err := openCA(context.Background(), cfg, fs, creds, l, gen)
	if err != nil {
		units.Close()
		db.Close()
		return nil, err
	}
	deps.LinkCA = ca
	link, err := linkEnds(cfg, ca, log)
	if err != nil {
		units.Close()
		db.Close()
		return nil, err
	}
	remote, err := remoteEnds(cfg, ca, log)
	if err != nil {
		units.Close()
		db.Close()
		return nil, err
	}
	deps.Links = map[string]*linkca.Link{}
	if link != nil {
		deps.Links[api.ChannelCTL] = link.cert
	}
	if remote != nil {
		deps.Links[api.ChannelRemote] = remote.cert
	}
	if p := cfg.Placement; p != nil && cfg.Web != nil {
		deps.PlacementRoot, deps.PlacementUser = p.Root, cfg.Web.DelegateUser
	}
	a, err := wiring.Build(deps)
	if err != nil {
		units.Close()
		db.Close()
		return nil, err
	}
	srv := &daemon.Server{Handler: daemon.AsHandler(a.Dispatcher), Log: log, Clock: clk}
	if ca != nil {
		srv.Certs = ca
	}
	return &app{server: srv, core: a, units: units, db: db, link: link, remote: remote}, nil
}

func runDaemon(configPath, listen string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("airctl daemon must run as root")
	}
	syscall.Umask(0o077)
	cfg, err := install.LoadConfig(&files.Root{}, configPath)
	if err != nil {
		return err
	}
	cfg, err = applyInstalled(&files.Root{}, cfg)
	if err != nil {
		return err
	}
	log := newLogger(cfg.Log)
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return err
	}
	l := layout.Layout{Root: cfg.Root}
	if err := system.SelfCheck(&files.Root{}, l, exe, configPath); err != nil {
		_ = sdnotify.Notify("STATUS=self-check failed: " + err.Error())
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
	defer a.core.Scheduler.Wait()
	var ln net.Listener
	if listen != "" {
		ln, err = daemon.Listen(listen, 0o666)
	} else {
		ln, err = daemon.ActivatedListener()
	}
	if err != nil {
		return err
	}
	_ = sdnotify.Notify("READY=1\nSTATUS=serving")
	every, err := daemon.StartWatchdog(ctx)
	if err != nil {
		return err
	}
	if every > 0 {
		log.Info("watchdog heartbeat", "every", every.String())
	}
	log.Info("airctld serving", "version", version, "root", cfg.Root)
	var bg sync.WaitGroup
	defer bg.Wait()
	if err := serveLink(ctx, a, cfg, &bg, log); err != nil {
		stop()
		return err
	}
	err = a.server.Serve(ctx, ln, daemon.PeerCredAdmission{})
	stop()
	_ = sdnotify.Notify("STOPPING=1")
	return err
}

// newLogger is the host agent's structured log: JSON records on stderr
// (journald keeps them per unit), at the configured level, each carrying
// the request id of the context it was logged with.
func newLogger(c install.LogConfig) *slog.Logger {
	h := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: install.LogLevels[c.Level]})
	return slog.New(module.LogHandler(h))
}

func privdropCmd() *cobra.Command {
	return &cobra.Command{Use: useras.Command, Hidden: true, DisableFlagParsing: true,
		Run: func(_ *cobra.Command, args []string) {
			os.Exit(useras.Main(args, os.Stdin, os.Stdout, os.Stderr))
		}}
}

// applyInstalled reads the applied unit record. With a record, the
// daemon consumes those names and refuses to start when config.json
// names a different set: changing units takes admin install. No record
// keeps the configuration names.
func applyInstalled(fs spi.Files, cfg install.Config) (install.Config, error) {
	inst, present, err := install.LoadInstalled(fs, layout.Layout{Root: cfg.Root}.Installed())
	if err != nil {
		return cfg, err
	}
	if err := install.CheckApplied(cfg, inst, present); err != nil {
		return cfg, err
	}
	return install.ApplyInstalled(cfg, inst, present), nil
}

// ctlUnit is the control service's unit ("" without a web section).
func ctlUnit(cfg install.Config) string {
	if cfg.Web == nil {
		return ""
	}
	return cfg.Units.Control
}

// ctlAccount is the control service's host account (web.delegate_user): its
// link is the host agent's only caller besides local root.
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

// openCA opens the host agent's link CA (<root>/.airctl/secrets/linkca) when the web section
// chooses the TCP link or a remote CLI entry is configured (nil otherwise).
func openCA(ctx context.Context, cfg install.Config, fs spi.Files, creds spi.Creds, l layout.Layout, ids ids.IDs) (*linkca.CA, error) {
	if !(cfg.Web != nil && cfg.Web.Channel.Mode == install.ChannelTCP) && cfg.RemoteCLI == nil {
		return nil, nil
	}
	ca := &linkca.CA{Creds: creds, Files: fs, Clock: clock.System{}, IDs: ids, Dir: l.LinkCA()}
	if err := ca.Open(ctx); err != nil {
		return nil, fmt.Errorf("link CA: %w", err)
	}
	return ca, nil
}

// linkEnd is the host agent's end of the control service's TCP link: its
// certificate, how a connection is admitted (the TLS handshake) and what
// keeps the certificate fresh (its renewals).
type linkEnd struct {
	cert  *linkca.Link
	admit daemon.Admission
	run   func(ctx context.Context)
}

// linkEnds opens the CTL link when the web section chooses the TCP link:
// the host agent's link CA (<root>/.airctl/secrets/linkca) issues the control service's bundle
// (root:<CTL group> 0640) when it has none or it nears expiry.
func linkEnds(cfg install.Config, ca *linkca.CA, log *slog.Logger) (*linkEnd, error) {
	if cfg.Web == nil || cfg.Web.Channel.Mode != install.ChannelTCP {
		return nil, nil
	}
	u, err := (&passwd.System{}).User(cfg.Web.DelegateUser)
	if err != nil {
		return nil, fmt.Errorf("web.delegate_user: %w", err)
	}
	link := &linkca.Link{CA: ca, Name: api.ChannelCTL, File: cfg.Web.Channel.CertFile, GID: int(u.GID)}
	if err := link.Ensure(); err != nil {
		return nil, fmt.Errorf("web.channel.cert_file: %w", err)
	}
	return &linkEnd{cert: link, admit: daemon.MutualTLSAdmission{Config: ca.ServerConfig(api.ChannelCTL), Link: api.ChannelCTL, Peer: access.Peer{UID: u.UID, GID: u.GID}, Clock: clock.System{}},
		run: func(ctx context.Context) {
			link.Renewals(ctx, func(err error) { log.Error("ctl link certificate renewal", "err", err) })
		}}, nil
}

// remoteEnd is the remote CLI entry's certificate as the host agent keeps it.
type remoteEnd struct {
	cert *linkca.Link
	run  func(ctx context.Context)
}

// remoteEnds opens the remote CLI entry's server bundle when remote_cli is
// configured (root:<control service group> 0640; the control service, which runs
// the entry, reads it): the link CA issues and renews it.
func remoteEnds(cfg install.Config, ca *linkca.CA, log *slog.Logger) (*remoteEnd, error) {
	if cfg.RemoteCLI == nil {
		return nil, nil
	}
	if cfg.Web == nil {
		return nil, fmt.Errorf("remote_cli requires web.delegate_user")
	}
	u, err := (&passwd.System{}).User(cfg.Web.DelegateUser)
	if err != nil {
		return nil, fmt.Errorf("web.delegate_user: %w", err)
	}
	link := &linkca.Link{CA: ca, Name: api.ChannelRemote, File: cfg.RemoteCLI.CertFile, GID: int(u.GID), Server: true, ServerName: api.RemoteServerName}
	if err := link.Ensure(); err != nil {
		return nil, fmt.Errorf("remote_cli.cert_file: %w", err)
	}
	return &remoteEnd{cert: link, run: func(ctx context.Context) {
		link.Renewals(ctx, func(err error) { log.Error("remote CLI entry certificate renewal", "err", err) })
	}}, nil
}

// serveLink serves the TCP link of the control service (any address, mutual
// TLS), every connection admitted by its handshake and counted as the control
// service.
func serveLink(ctx context.Context, a *app, cfg install.Config, bg *sync.WaitGroup, log *slog.Logger) error {
	if a.remote != nil {
		bg.Add(1)
		go func() {
			defer bg.Done()
			a.remote.run(ctx)
		}()
	}
	if a.link == nil || cfg.Web == nil {
		return nil
	}
	tl, err := net.Listen("tcp", cfg.Web.Channel.Listen)
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); _ = tl.Close() }()
	bg.Add(1)
	go func() {
		defer bg.Done()
		a.link.run(ctx)
	}()
	bg.Add(1)
	go func() {
		defer bg.Done()
		if err := a.server.Serve(ctx, tl, a.link.admit); err != nil {
			log.Error("ctl link", "err", err)
		}
	}()
	return nil
}

// daemonSettings are the host agent's configured settings.
func daemonSettings(cfg install.Config) api.AgentSettings {
	s := api.AgentSettings{Root: cfg.Root, Socket: cfg.Socket, UnitDir: cfg.UnitDir}
	if w := cfg.Web; w != nil {
		s.ControlUnit, s.CTLUser = cfg.Units.Control, w.DelegateUser
	}
	return s
}
