package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	ctlsqlite "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sdnotify"

	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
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
			dbPath := database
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
			// a fresh ctl.db records the current key's ID with its schema
			db, err := ctlsqlite.Open(dbPath, cur.ID())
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
			role := cfg.ControlRole()
			if role != ctlserver.RoleSpoke {
				if err := ctl.Identity.Sweep(ctx); err != nil {
					return err
				}
				// a changed managed template of user is only announced
				if err := ctl.Policy.CheckTemplate(ctx); err != nil {
					return err
				}
			}
			// requests a previous run left between its audit intent and
			// result are settled through plan.query (before anything new is
			// served, the head bounds what is settled)
			head, err := ctl.Head(ctx)
			if err != nil {
				return err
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
			if promote {
				// the records are under the next key: the host agent makes it
				// current and restarts this service; a failure is retried at
				// the next start (the service runs on the next key meanwhile)
				spawn(func() {
					if _, err := daemon.PromoteMasterKey(ctx); err != nil {
						log.Error("master key promotion", "err", err)
					}
				})
			}
			spawn(func() { ctl.Feed.Run(ctx) })
			spawn(func() { ctl.Reconcile.Run(ctx) })
			spawn(func() { ctl.Cert.Run(ctx) })
			spawn(func() { ctl.Redeliveries.Run(ctx) })
			spawn(func() { ctl.Monitor.Run(ctx) })
			if role != ctlserver.RoleSpoke {
				spawn(func() { ctl.Gateway.Run(ctx) })
				if gw != nil {
					gw.process.attach(ctl.Gateway)
					spawn(func() { gw.process.sup.Run(ctx) })
				}
				spawn(func() { ctl.Notify.Run(ctx) })
				spawn(func() { ctl.Discovery.Run(ctx) })
			}
			ll, err := ctlserver.ListenLocal(cfg.LocalSocketPath())
			if err != nil {
				return err
			}
			local := &ctlserver.Local{Resolve: ctl.Identity, Dispatch: ctl.Dispatcher.Dispatch, NewID: ids.Random{Clock: clock.System{}}.New}
			go func() { <-ctx.Done(); _ = ll.Close() }()
			spawn(func() {
				if err := local.Serve(ctx, ll); err != nil {
					log.Error("local socket", "err", err)
				}
			})
			if err := serveRemote(ctx, cfg, ctl, daemon, log); err != nil {
				return err
			}
			if err := serveNodeHub(ctx, cfg, ctl, daemon, log); err != nil {
				return err
			}
			if role == ctlserver.RoleSpoke {
				fmt.Fprintf(cmd.OutOrStdout(), "airctl ctl-service: spoke mode, daemon link %s\n", cfg.Agent.Mode)
				_ = sdnotify.Notify("READY=1\nSTATUS=serving-spoke")
				<-ctx.Done()
				stop()
				bg.Wait()
				return nil
			}
			l, err := ctlserver.Listen(cfg.Listen)
			if err != nil {
				return err
			}
			srv := &ctlserver.Server{AllowedHosts: cfg.AllowedHosts, Dispatch: ctl.Dispatcher.Dispatch, Bearer: ctl.Identity.Bearer, Revision: ctl.Dispatcher.Authz.Revision,
				NewID: ids.Random{Clock: clock.System{}}.New, Challenge: ctl.Challenges.Answer, Site: webui.Site(), SSO: ctl.SSO, Metrics: ctl.Telemetry}
			hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10}
			go func() {
				<-ctx.Done()
				shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = hs.Shutdown(shutCtx)
			}()
			fmt.Fprintf(cmd.OutOrStdout(), "airctl ctl-service: listening (%s), daemon link %s\n", cfg.Listen.Mode, cfg.Agent.Mode)
			// Type=notify: the start job (an install, a restart) ends once every listener is up
			_ = sdnotify.Notify("READY=1\nSTATUS=serving")
			err = hs.Serve(l)
			stop()
			bg.Wait()
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		}}
	c.Flags().StringVar(&database, "database", installLayout().ControlDB(), "control database path (set by the unit)")
	c.Flags().StringVar(&config, "config", installLayout().CTLServiceConfig(), "control service configuration")
	return c
}
