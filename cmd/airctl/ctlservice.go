package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/ids"
	ctlsqlite "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	ctlaudit "github.com/A1rcreach/AirCLI-CTL/internal/control/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/identity"
	ctlwiring "github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"

	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
)

// ctlServiceCmd runs the CTL service (systemd runs it as its own account
// behind the gateway module).
func ctlServiceCmd() *cobra.Command {
	var config string
	c := &cobra.Command{Use: "ctl-service", Short: "CTL service: the HTTP service of the web console (run by systemd)", Hidden: true, Args: cobra.NoArgs,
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
			link, err := ctlserver.NewLink(cfg.Daemon, func(path string) (*keyring.Ring, error) {
				return openKeys(ctx, path, uint32(os.Getgid()), linkKeyMode, log)
			})
			if err != nil {
				return err
			}
			db, err := ctlsqlite.Open(cfg.DatabaseFile())
			if err != nil {
				return err
			}
			defer db.Close()
			ops, err := ctlwiring.Ops()
			if err != nil {
				return err
			}
			disp := &dispatch.Dispatcher{Ops: ops, Authz: dispatch.DenyAll{},
				Audit: &ctlaudit.Log{Store: ctlwiring.View(db, ctlwiring.AuditRepo), Clock: clock.System{}}}
			ll, err := ctlserver.ListenLocal(cfg.LocalSocketPath())
			if err != nil {
				return err
			}
			local := &ctlserver.Local{Resolve: &identity.Resolver{Accounts: ctlwiring.View(db, ctlwiring.AccountRepo)},
				Dispatch: disp.Dispatch, NewID: ids.Random{Clock: clock.System{}}.New}
			go func() { <-ctx.Done(); _ = ll.Close() }()
			go func() {
				if err := local.Serve(ctx, ll); err != nil {
					log.Error("local socket", "err", err)
				}
			}()
			l, err := ctlserver.Listen(cfg.Listen)
			if err != nil {
				return err
			}
			srv := &ctlserver.Server{AllowedHosts: cfg.AllowedHosts,
				Dial: func() (ctlserver.Caller, error) { return link.Dial() }}
			hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10}
			go func() { <-ctx.Done(); _ = hs.Close() }()
			fmt.Fprintf(cmd.OutOrStdout(), "airctl ctl-service: listening (%s), daemon link %s\n", cfg.Listen.Mode, cfg.Daemon.Mode)
			if err := hs.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		}}
	c.Flags().StringVar(&config, "config", ctlserver.ConfigPath, "CTL service configuration")
	return c
}
