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

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/accounts"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/backend/nohup"
	systemdbackend "github.com/A1rcreach/AirCLI-CTL/internal/adapter/backend/systemd"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/channel/email"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/creds"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/docker"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/dpkg"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/files"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/fswatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/journald"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/keygen"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/privdrop"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/procs"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/scan"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/sshdcfg"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/systemd"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/unitfiles"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/backendsel"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/core"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/install"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/system"
	"github.com/A1rcreach/AirCLI-CTL/internal/daemon"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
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
	core   *core.App
	units  *systemd.Manager
	db     *sqlite.DB
}

func wire(cfg install.Config, log *slog.Logger) (*app, error) {
	l := layout.Layout{Root: cfg.Root}
	fs := &files.Root{Allowed: []string{cfg.Root, cfg.UnitDir, cfg.SshdConfig, "/etc/sudoers.d"}}
	for _, d := range []string{l.OpBackups(), l.UnitBackups(), l.Keys(), l.Scratch(), l.Secrets()} {
		if err := fs.EnsureDir(d, layout.StateMode, 0, 0); err != nil {
			return nil, err
		}
	}
	db, err := sqlite.Open(l.DB(), sqlite.Seed{
		AdminGroups: []string{"sudo"},
		OpsGroup:    cfg.OpsGroup,
		OpsOps:      []string{"service.start", "service.stop", "service.restart", "service.backup", "monitor.check"},
		Now:         time.Now().Unix(),
	})
	if err != nil {
		return nil, err
	}
	chans, err := channels(cfg.NotifyChannels)
	if err != nil {
		db.Close()
		return nil, err
	}
	units, err := systemd.Dial(cfg.Bus)
	if err != nil {
		db.Close()
		return nil, err
	}
	proc := procs.New("")
	dock := &docker.CLI{Binary: "/usr/bin/docker"}
	backends := backendsel.New(
		&systemdbackend.Backend{Units: units, UnitFiles: &unitfiles.Store{UnitDir: cfg.UnitDir, ScratchDir: l.Scratch()}, FS: fs},
		&nohup.Backend{Root: cfg.Root},
	)
	a, err := core.Build(core.Deps{
		Layout: l, OpsUser: cfg.OpsUser, OpsGroup: cfg.OpsGroup, Now: time.Now, Log: log,
		Store: db, Files: fs, Units: units, Backends: backends,
		Accounts:   &accounts.System{},
		Dropped:    &privdrop.Dropper{Self: "/proc/self/exe"},
		KeyGen:     &keygen.SSHKeygen{Binary: "/usr/bin/ssh-keygen"},
		Ports:      proc,
		Procs:      proc,
		Containers: dock,
		Mounts:     dock,
		Watcher:    fswatch.Watcher{},
		Scanner:    scan.Scanner{},
		Packages:   &dpkg.Query{Binary: "/usr/bin/dpkg-query"},
		Anchor:     &journald.Anchor{},
		Sshd:       &sshdcfg.Sshd{Binary: cfg.SshdBinary, ConfigDir: cfg.SshdConfig},
		SshUnit:    cfg.SshUnit, AptGet: cfg.AptGet,
		Creds:    &creds.SystemdCreds{Binary: "/usr/bin/systemd-creds"},
		CredExec: install.BinLink,
		Channels: chans,
	})
	if err != nil {
		units.Close()
		db.Close()
		return nil, err
	}
	srv := &daemon.Server{Dispatcher: a.Dispatcher, Log: log}
	return &app{server: srv, core: a, units: units, db: db}, nil
}

func runDaemon(configPath, listen string) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if os.Geteuid() != 0 {
		return fmt.Errorf("airctl daemon must run as root")
	}
	syscall.Umask(0o077)
	cfg, err := install.LoadConfig(&files.Root{}, configPath)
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
