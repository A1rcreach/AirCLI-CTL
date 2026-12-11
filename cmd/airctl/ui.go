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

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/webui"
)

// uiCmd serves the local notification page as the calling user.
func uiCmd() *cobra.Command {
	var listen string
	c := &cobra.Command{Use: "ui", Short: "local notification page on 127.0.0.1 (one-time login link; ssh -L for remote use)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			socket, _ := cmd.Flags().GetString("socket")
			l, err := webui.Listen(listen)
			if err != nil {
				return err
			}
			srv, link := webui.New(l, ids.Random{Clock: clock.System{}}, webui.Socket(socket))
			fmt.Fprintf(cmd.OutOrStdout(), "open %s\n(the link works once; Ctrl-C stops the page)\n", link)
			hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second}
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			go func() { <-ctx.Done(); _ = hs.Close() }()
			if err := hs.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		}}
	c.Flags().StringVar(&listen, "listen", "127.0.0.1:0", "listen address (127.0.0.1 only; port 0 = random)")
	return c
}
