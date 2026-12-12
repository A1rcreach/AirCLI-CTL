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

	"github.com/A1rcreach/AirCLI-CTL/internal/webui/bridge"
)

// webCmd runs the gateway-mode bridge (systemd runs it as the delegate
// account behind Caddy + Authelia).
func webCmd() *cobra.Command {
	var config string
	c := &cobra.Command{Use: "web", Short: "gateway-mode web bridge (run by systemd behind the gateway)", Hidden: true, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			b, err := os.ReadFile(config)
			if err != nil {
				return fmt.Errorf("web config: %w", err)
			}
			cfg, err := bridge.Parse(b)
			if err != nil {
				return err
			}
			tr, err := bridge.NewTransport(cfg.Transport, os.ReadFile)
			if err != nil {
				return err
			}
			l, err := tr.Listen()
			if err != nil {
				return err
			}
			hs := &http.Server{Handler: &bridge.Server{Transport: tr, AllowedHosts: cfg.AllowedHosts, Dial: bridge.Socket(cfg.Socket)},
				ConnContext: tr.ConnContext, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			go func() { <-ctx.Done(); _ = hs.Close() }()
			fmt.Fprintf(cmd.OutOrStdout(), "airctl web: %s transport on %s\n", cfg.Transport.Mode, l.Addr())
			if err := hs.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		}}
	c.Flags().StringVar(&config, "config", bridge.ConfigPath, "bridge configuration")
	return c
}
