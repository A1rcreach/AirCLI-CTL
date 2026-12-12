package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/ctlservice"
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
			cfg, err := ctlservice.Parse(b)
			if err != nil {
				return err
			}
			link, err := ctlservice.NewLink(cfg.Daemon, os.ReadFile)
			if err != nil {
				return err
			}
			l, err := ctlservice.Listen(cfg.Listen)
			if err != nil {
				return err
			}
			srv := &ctlservice.Server{AllowedHosts: cfg.AllowedHosts,
				Dial: func() (ctlservice.Caller, error) { return link.Dial() }}
			hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			go func() { <-ctx.Done(); _ = hs.Close() }()
			fmt.Fprintf(cmd.OutOrStdout(), "airctl ctl-service: listening (%s), daemon link %s\n", cfg.Listen.Mode, cfg.Daemon.Mode)
			if err := hs.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		}}
	c.Flags().StringVar(&config, "config", ctlservice.ConfigPath, "CTL service configuration")
	return c
}
