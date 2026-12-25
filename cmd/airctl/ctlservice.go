package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	ctlsqlite "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	jitapp "github.com/A1rcreach/AirCLI-CTL/internal/control/app/jit"
	ctlwiring "github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sdnotify"
	"github.com/A1rcreach/AirCLI-CTL/internal/webui"
)

// ctlServiceCmd runs the control service (systemd runs it as its own account
// behind the gateway module).
func ctlServiceCmd() *cobra.Command {
	var config, database string
	c := &cobra.Command{Use: "ctl-service", Short: "control service: the HTTP service of the web console (run by systemd)", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := os.ReadFile(config)
			if err != nil {
				return fmt.Errorf("ctl-service config: %w", err)
			}
			cfg, err := ctlserver.Parse(b)
			if err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
			link, err := ctlserver.NewLink(cfg.Agent)
			if err != nil {
				return err
			}
			cur, next, err := loadMasterKeys()
			if err != nil {
				return err
			}
			memberRules := authz.MemberTemplate()
			db, err := ctlsqlite.Open(database, cur.ID(), ctlsqlite.Seed{MemberRules: memberRules, MemberDigest: authz.RuleDigest(memberRules)})
			if err != nil {
				return err
			}
			defer db.Close()
			daemon := &ctlserver.Daemon{Link: link}
			gw, err := openGateway(cfg, installLayout().GatewayProgram(), daemon)
			if err != nil {
				return err
			}
			ctl, promote, err := assembleControl(ctx, cfg, db, cur, next, daemon, gw, log)
			if err != nil {
				return err
			}

			switch cfg.ControlRole() {
			case ctlserver.RoleSpoke:
				return runSpoke(ctx, stop, cmd, cfg, ctl, daemon, promote, log)
			case ctlserver.RoleHub:
				return runHub(ctx, stop, cmd, cfg, ctl, daemon, gw, promote, log)
			default:
				return runStandalone(ctx, stop, cmd, cfg, ctl, daemon, gw, promote, log)
			}
		}}
	c.Flags().StringVar(&database, "database", installLayout().ControlDB(), "control database path (set by the unit)")
	c.Flags().StringVar(&config, "config", installLayout().CTLServiceConfig(), "control service configuration")
	return c
}

func startCommonLoops(ctx context.Context, ctl *ctlwiring.App, log *slog.Logger) (*sync.WaitGroup, func(func()), error) {
	head, err := ctl.Head(ctx)
	if err != nil {
		return nil, nil, err
	}
	var bg sync.WaitGroup
	spawn := func(fn func()) {
		bg.Add(1)
		go func() {
			defer bg.Done()
			fn()
		}()
	}
	if open, serr := ctl.Settle(ctx, head); serr != nil || open > 0 {
		if serr != nil {
			log.Warn("initial settle incomplete; continuing in background", "open", open, "err", serr)
		}
		spawn(func() { ctl.SettleOpen(ctx, head, 2*time.Second) })
	}
	spawn(func() { ctl.Feed.Run(ctx) })
	spawn(func() { ctl.Reconcile.Run(ctx) })
	spawn(func() { ctl.Cert.Run(ctx) })
	spawn(func() { ctl.Redeliveries.Run(ctx) })
	spawn(func() { ctl.Monitor.Run(ctx) })
	if ctl.Outbox != nil {
		spawn(func() { ctl.Outbox.Run(ctx) })
	}
	return &bg, spawn, nil
}

func startLocalSocket(ctx context.Context, cfg ctlserver.Config, ctl *ctlwiring.App, spawn func(func()), log *slog.Logger) error {
	ll, err := ctlserver.ListenLocal(cfg.LocalSocketPath())
	if err != nil {
		return err
	}
	// Local CLI grants bind to the operator account; connection close does not revoke.
	local := &ctlserver.Local{Resolve: ctl.Identity, Dispatch: ctl.Dispatcher.Dispatch, NewID: ids.Random{Clock: clock.System{}}.New, Log: log}
	go func() { <-ctx.Done(); _ = ll.Close() }()
	spawn(func() {
		if err := local.Serve(ctx, ll); err != nil {
			log.Error("local socket", "err", err)
		}
	})
	return nil
}

func runSpoke(ctx context.Context, stop context.CancelFunc, cmd *cobra.Command, cfg ctlserver.Config, ctl *ctlwiring.App, daemon *ctlserver.Daemon, promote bool, log *slog.Logger) error {
	bg, spawn, err := startCommonLoops(ctx, ctl, log)
	if err != nil {
		return err
	}
	defer bg.Wait()
	if ctl.JIT != nil {
		if _, err := ctl.JIT.SweepExpired(ctx); err != nil {
			log.Warn("jit startup reconcile", "err", err)
		}
		spawn(func() { ctl.JIT.Run(ctx) })
	}
	if err := startLocalSocket(ctx, cfg, ctl, spawn, log); err != nil {
		stop()
		return err
	}
	if err := serveNodeHub(ctx, cfg, ctl, daemon, bg, log); err != nil {
		stop()
		return err
	}
	if ctl.Telemetry != nil {
		ctl.Telemetry.SkipLocalStream = true
		spawn(func() { ctl.Telemetry.Run(ctx) })
	}
	if err := startMetricsServer(ctx, cfg, ctl, bg, log); err != nil {
		stop()
		return err
	}
	if cfg.Listen.Mode != "" {
		l, err := ctlserver.Listen(cfg.Listen)
		if err != nil {
			stop()
			return err
		}
		ssoSrv := &ctlserver.Server{AllowedHosts: cfg.AllowedHosts, SSO: ctl.SSO}
		hs := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/sso/forward-auth" {
					http.NotFound(w, r)
					return
				}
				ssoSrv.ServeHTTP(w, r)
			}),
			ReadHeaderTimeout: 10 * time.Second,
			MaxHeaderBytes:    64 << 10,
		}
		bg.Add(2)
		go func() {
			defer bg.Done()
			if err := hs.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Error("spoke sso forward-auth listener failed", "err", err)
			}
		}()
		go func() {
			defer bg.Done()
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = hs.Shutdown(shutCtx)
		}()
	}
	fmt.Fprintf(cmd.OutOrStdout(), "airctl ctl-service: spoke mode, daemon link %s\n", cfg.Agent.Mode)
	_ = sdnotify.Notify("READY=1\nSTATUS=serving-spoke")
	if promote {
		// After READY, and not on the shutdown WaitGroup: promote asks the
		// host agent to restart this unit, so the goroutine must not be
		// awaited on stop (that deadlocks stop-sigterm against Restart's
		// JobRemoved wait).
		go func() {
			if _, err := daemon.PromoteMasterKey(context.Background()); err != nil {
				log.Error("master key promotion", "err", err)
			}
		}()
	}
	<-ctx.Done()
	stop()
	return nil
}

func startMetricsServer(ctx context.Context, cfg ctlserver.Config, ctl *ctlwiring.App, bg *sync.WaitGroup, log *slog.Logger) error {
	if cfg.MetricsListen == "" {
		return nil
	}
	ml, err := net.Listen("tcp", cfg.MetricsListen)
	if err != nil {
		return err
	}
	mhs := &http.Server{
		Handler:           ctlserver.NewMetricsHandler(ctl.Telemetry, ctl.Notify, ctl.Backup),
		ReadHeaderTimeout: 5 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	bg.Add(2)
	go func() {
		defer bg.Done()
		if err := mhs.Serve(ml); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("metrics listener failed", "err", err)
		}
	}()
	go func() {
		defer bg.Done()
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = mhs.Shutdown(shutCtx)
	}()
	return nil
}

func runHub(ctx context.Context, stop context.CancelFunc, cmd *cobra.Command, cfg ctlserver.Config, ctl *ctlwiring.App, daemon *ctlserver.Daemon, gw *gatewayChild, promote bool, log *slog.Logger) error {
	return runFullServer(ctx, stop, cmd, cfg, ctl, daemon, gw, promote, log)
}

func runStandalone(ctx context.Context, stop context.CancelFunc, cmd *cobra.Command, cfg ctlserver.Config, ctl *ctlwiring.App, daemon *ctlserver.Daemon, gw *gatewayChild, promote bool, log *slog.Logger) error {
	return runFullServer(ctx, stop, cmd, cfg, ctl, daemon, gw, promote, log)
}

func runFullServer(ctx context.Context, stop context.CancelFunc, cmd *cobra.Command, cfg ctlserver.Config, ctl *ctlwiring.App, daemon *ctlserver.Daemon, gw *gatewayChild, promote bool, log *slog.Logger) error {
	if err := ctl.Identity.Sweep(ctx); err != nil {
		return err
	}
	if _, err := ctl.Policy.SweepExpired(ctx); err != nil {
		return err
	}
	if err := ctl.Policy.CheckTemplate(ctx); err != nil {
		return err
	}
	bg, spawn, err := startCommonLoops(ctx, ctl, log)
	if err != nil {
		return err
	}
	defer bg.Wait()
	spawn(func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_, _ = ctl.Policy.SweepExpired(ctx)
			}
		}
	})
	spawn(func() { ctl.Gateway.Run(ctx) })
	if gw != nil {
		gw.process.attach(ctl.Gateway)
		spawn(func() { gw.process.sup.Run(ctx) })
	}
	spawn(func() { ctl.Notify.Run(ctx) })
	spawn(func() { ctl.Discovery.Run(ctx) })
	if ctl.SSO != nil {
		spawn(func() { ctl.SSO.Run(ctx) })
	}
	if ctl.Telemetry != nil {
		spawn(func() { ctl.Telemetry.Run(ctx) })
	}
	if ctl.JIT != nil {
		if _, err := ctl.JIT.SweepExpired(ctx); err != nil {
			log.Warn("jit startup reconcile", "err", err)
		}
		spawn(func() { ctl.JIT.Run(ctx) })
	}
	if ctl.Backup != nil {
		if err := ctl.Backup.Start(ctx); err != nil {
			stop()
			return err
		}
		defer ctl.Backup.Stop()
	}

	if err := startLocalSocket(ctx, cfg, ctl, spawn, log); err != nil {
		stop()
		return err
	}
	if err := serveRemote(ctx, cfg, ctl, daemon, bg, log); err != nil {
		stop()
		return err
	}
	if err := serveNodeHub(ctx, cfg, ctl, daemon, bg, log); err != nil {
		stop()
		return err
	}
	if err := startMetricsServer(ctx, cfg, ctl, bg, log); err != nil {
		stop()
		return err
	}
	l, err := ctlserver.Listen(cfg.Listen)
	if err != nil {
		stop()
		return err
	}
	srv := &ctlserver.Server{
		AllowedHosts: cfg.AllowedHosts,
		Dispatch:     ctl.Dispatcher.Dispatch,
		Bearer:       ctl.Identity.Bearer,
		Revision:     ctl.Dispatcher.PDP.Revision,
		NewID:        ids.Random{Clock: clock.System{}}.New,
		Challenge:    ctl.Challenges.Answer,
		Site:         webui.Site(),
		SSO:          ctl.SSO,
		Log:          log,
		Sessions: func() ctlserver.SessionLifecycle {
			if ctl.JIT == nil {
				return nil
			}
			return jitapp.Bridge{Module: ctl.JIT, Live: ctl.JIT.Live, Stopping: func() bool { return ctx.Err() != nil }}
		}(),
	}
	hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10}
	bg.Add(1)
	go func() {
		defer bg.Done()
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(shutCtx)
	}()
	fmt.Fprintf(cmd.OutOrStdout(), "airctl ctl-service: listening (%s), daemon link %s\n", cfg.Listen.Mode, cfg.Agent.Mode)
	_ = sdnotify.Notify("READY=1\nSTATUS=serving")
	if promote {
		// After READY, and not on the shutdown WaitGroup: promote asks the
		// host agent to restart this unit, so the goroutine must not be
		// awaited on stop (that deadlocks stop-sigterm against Restart's
		// JobRemoved wait).
		go func() {
			if _, err := daemon.PromoteMasterKey(context.Background()); err != nil {
				log.Error("master key promotion", "err", err)
			}
		}()
	}
	err = hs.Serve(l)
	stop()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
