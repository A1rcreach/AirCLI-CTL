package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"

	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/modules"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/system"
	"github.com/A1rcreach/AirCLI-CTL/internal/daemon"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/accounts"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/docker"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/dpkg"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/files"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/journald"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/keygen"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/privdrop"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/procfs"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/sshdcfg"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/systemd"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/unitfiles"
	"github.com/A1rcreach/AirCLI-CTL/internal/release"
	"github.com/A1rcreach/AirCLI-CTL/internal/store"
)

func daemonCmd() *cobra.Command {
	var listen, config string
	c := &cobra.Command{Use: "daemon", Short: "run airctld (started by systemd)", Hidden: true, Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return runDaemon(config, listen) }}
	c.Flags().StringVar(&listen, "listen", "", "listen on this socket path instead of socket activation")
	c.Flags().StringVar(&config, "config", release.ConfigPath, "configuration file")
	_ = c.Flags().MarkHidden("config")
	return c
}

// app is the wired daemon.
type app struct {
	server *daemon.Server
	set    *modules.Set
	units  *systemd.Manager
	db     *store.DB
}

func wire(cfg release.Config, log *slog.Logger) (*app, error) {
	l := layout.Layout{Root: cfg.Root}
	fs := &files.Root{Allowed: []string{cfg.Root, cfg.UnitDir, cfg.SshdConfig, "/etc/sudoers.d"}}
	for _, d := range []string{l.OpBackups(), l.UnitBackups(), l.Keys(), l.Scratch()} {
		if err := fs.EnsureDir(d, layout.StateMode, 0, 0); err != nil {
			return nil, err
		}
	}
	db, err := store.Open(l.DB())
	if err != nil {
		return nil, err
	}
	units, err := systemd.Dial(cfg.Bus)
	if err != nil {
		db.Close()
		return nil, err
	}
	proc := &procfs.Proc{}
	set, err := modules.Build(modules.Deps{
		Layout: l, OpsUser: cfg.OpsUser, OpsGroup: cfg.OpsGroup, Now: time.Now, Log: log,
		Store: db, Files: fs, Units: units,
		UnitFiles:  &unitfiles.Store{UnitDir: cfg.UnitDir, ScratchDir: l.Scratch()},
		Accounts:   &accounts.System{},
		Dropped:    &privdrop.Dropper{Self: "/proc/self/exe"},
		KeyGen:     &keygen.SSHKeygen{Binary: "/usr/bin/ssh-keygen"},
		Ports:      proc,
		Procs:      proc,
		Containers: &docker.CLI{Binary: "/usr/bin/docker"},
		Packages:   &dpkg.Query{Binary: "/usr/bin/dpkg-query"},
		Anchor:     &journald.Anchor{},
		Sshd:       &sshdcfg.Sshd{Binary: cfg.SshdBinary, ConfigDir: cfg.SshdConfig},
		SshUnit:    cfg.SshUnit, AptGet: cfg.AptGet,
	})
	if err != nil {
		units.Close()
		db.Close()
		return nil, err
	}
	srv := &daemon.Server{Store: db, Handlers: set.Handlers, Resolve: set.Identity.Resolve, Log: log}
	if err := srv.SelfCheck(); err != nil {
		units.Close()
		db.Close()
		return nil, err
	}
	return &app{server: srv, set: set, units: units, db: db}, nil
}

func runDaemon(configPath, listen string) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if os.Geteuid() != 0 {
		return fmt.Errorf("airctl daemon must run as root")
	}
	syscall.Umask(0o077)
	cfg, err := release.LoadConfig(configPath)
	if err != nil {
		return err
	}
	exe, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return err
	}
	l := layout.Layout{Root: cfg.Root}
	if err := system.SelfCheck(&files.Root{}, l, exe, configPath); err != nil {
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
	rep, err := a.set.Journal.Recover(ctx)
	if err != nil {
		return fmt.Errorf("journal recovery: %w", err)
	}
	if len(rep.Committed)+len(rep.RolledBack)+len(rep.Failed) > 0 {
		log.Warn("recovered unfinished operations", "committed", rep.Committed, "rolled_back", rep.RolledBack, "failed", rep.Failed)
		a.set.Events.Publish(ctx, "daemon.recovered", "journal", fmt.Sprintf("committed=%d rolled_back=%d failed=%d", len(rep.Committed), len(rep.RolledBack), len(rep.Failed)))
	}
	if _, _, err := a.set.Audit.AnchorNow(ctx); err != nil {
		log.Error("audit anchor", "err", err)
	}
	go a.set.Audit.Run(ctx, time.Hour)
	go a.set.Events.WatchUnits(ctx, a.units, a.set.Service.WatchedUnits)
	go a.set.Reconcile.Run(ctx, cfg.ReconcileEvery())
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
	log.Info("airctld serving", "version", version, "root", cfg.Root)
	err = a.server.Serve(ctx, ln)
	_ = daemon.Notify("STOPPING=1")
	return err
}

func privdropCmd() *cobra.Command {
	return &cobra.Command{Use: privdrop.Command, Hidden: true, DisableFlagParsing: true,
		Run: func(_ *cobra.Command, args []string) {
			os.Exit(privdrop.Main(args, os.Stdin, os.Stdout, os.Stderr))
		}}
}
