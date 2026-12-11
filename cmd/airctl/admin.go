package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/accounts"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/systemd"
	"github.com/A1rcreach/AirCLI-CTL/internal/release"
)

func adminCmd() *cobra.Command {
	c := &cobra.Command{Use: "admin", Short: "install, uninstall or roll back airctl on this host (root only, local)"}
	var config string
	c.PersistentFlags().StringVar(&config, "config", release.ConfigPath, "configuration file")
	_ = c.PersistentFlags().MarkHidden("config")
	var noImport bool
	install := &cobra.Command{Use: "install", Short: "install or upgrade to this binary", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withInstaller(cmd, config, func(ctx context.Context, in *release.Installer) error {
				if _, err := in.Install(ctx); err != nil {
					return err
				}
				return postInstall(ctx, cmd.OutOrStdout(), in.Config, !noImport)
			})
		}}
	install.Flags().BoolVar(&noImport, "no-import", false, "do not import legacy data")
	uninstall := &cobra.Command{Use: "uninstall", Short: "stop and remove the units and command link; keep data", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withInstaller(cmd, config, func(ctx context.Context, in *release.Installer) error { return in.Uninstall(ctx) })
		}}
	var snap string
	rollback := &cobra.Command{Use: "rollback", Short: "restore the installation before the last install (Python artifacts included)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withInstaller(cmd, config, func(ctx context.Context, in *release.Installer) error {
				_, err := in.Rollback(ctx, snap)
				return err
			})
		}}
	rollback.Flags().StringVar(&snap, "snapshot", "", "snapshot id (default: newest)")
	c.AddCommand(install, uninstall, rollback)
	return c
}

func withInstaller(cmd *cobra.Command, config string, fn func(context.Context, *release.Installer) error) error {
	if os.Geteuid() != 0 {
		return errors.New("airctl admin must run as root")
	}
	cfg := release.DefaultConfig()
	if c, err := release.LoadConfig(config); err == nil {
		cfg = c
	} else if !fsx.IsNotExist(errors.Unwrap(err)) && !fsx.IsNotExist(err) {
		return err
	}
	units, err := systemd.Dial(cfg.Bus)
	if err != nil {
		return err
	}
	defer units.Close()
	self, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return err
	}
	in := &release.Installer{Units: units, Accounts: &accounts.System{}, Config: cfg, ConfigPath: config,
		Version: version, Self: self, Out: cmd.OutOrStdout(), Now: time.Now, Visudo: "/usr/sbin/visudo"}
	ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
	defer cancel()
	return fn(ctx, in)
}

// postInstall waits for the daemon, imports legacy data once and reports health.
func postInstall(ctx context.Context, out io.Writer, cfg release.Config, doImport bool) error {
	var c *apiclient.Client
	var err error
	for i := 0; i < 100; i++ {
		if c, err = apiclient.Dial(cfg.Socket); err == nil {
			if err = c.Call(api.OpWhoami, struct{}{}, &api.WhoamiResult{}); err == nil {
				break
			}
			c.Close()
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return fmt.Errorf("daemon did not answer after install: %w", err)
	}
	defer c.Close()
	var h api.HealthResult
	if err := c.Call(api.OpHealth, struct{}{}, &h); err != nil {
		return err
	}
	inventory := path.Join(cfg.Root, "inventory", "installs.json")
	if ok, _ := fsx.Exists(inventory); doImport && ok && h.Services == 0 {
		var r api.OpResult
		if err := c.Call(api.OpImportLegacy, api.ImportLegacyParams{Root: cfg.Root}, &r); err != nil {
			return fmt.Errorf("legacy import: %w", err)
		}
		fmt.Fprintln(out, "legacy import:", r.Message)
		if err := c.Call(api.OpHealth, struct{}{}, &h); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "health: services=%d drift=%d unfinished=%d audit=%s\n", h.Services, h.Drift, h.Unfinished, h.AuditChain)
	return nil
}
