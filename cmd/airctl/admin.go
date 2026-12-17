package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/snapshot"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/install"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/files"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/passwd"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/systemd"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/retry"
)

func adminCmd() *cobra.Command {
	c := &cobra.Command{Use: "admin", Short: "install, uninstall or roll back airctl on this host (root only, local)"}
	var config string
	c.PersistentFlags().StringVar(&config, "config", install.ConfigPath, "configuration file")
	_ = c.PersistentFlags().MarkHidden("config")
	inst := &cobra.Command{Use: "install", Short: "install or upgrade to this binary", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withInstaller(cmd, config, func(ctx context.Context, in *install.Installer) error {
				if _, err := in.Install(ctx); err != nil {
					return err
				}
				if err := postInstall(ctx, cmd.OutOrStdout(), in.Config); err != nil {
					return err
				}
				return in.StartControl(ctx)
			})
		}}
	uninstall := &cobra.Command{Use: "uninstall", Short: "stop and remove the units and command link; keep data", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withInstaller(cmd, config, func(ctx context.Context, in *install.Installer) error { return in.Uninstall(ctx) })
		}}
	var snap string
	rollback := &cobra.Command{Use: "rollback", Short: "go back to the previous release (or uninstalled, after a first install)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withInstaller(cmd, config, func(ctx context.Context, in *install.Installer) error {
				_, err := in.Rollback(ctx, snap)
				return err
			})
		}}
	rollback.Flags().StringVar(&snap, "snapshot", "", "snapshot id (default: newest)")
	c.AddCommand(inst, uninstall, rollback)
	return c
}

func withInstaller(cmd *cobra.Command, config string, fn func(context.Context, *install.Installer) error) error {
	if os.Geteuid() != 0 {
		return errors.New("airctl admin must run as root")
	}
	cfg := install.DefaultConfig()
	reader := &files.Root{}
	if c, err := install.LoadConfig(reader, config); err == nil {
		cfg = c
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	units, err := systemd.Dial(cfg.Bus)
	if err != nil {
		return err
	}
	defer units.Close()
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return err
	}
	acc := &passwd.System{}
	in := &install.Installer{Units: units, Directory: acc, Users: acc, Groups: acc, Config: cfg, ConfigPath: config,
		Files: &files.Root{Allowed: install.Allowed(cfg, config)}, Snapshots: &snapshot.Store{Dir: install.SnapshotDir(cfg)},
		Release: version, Binary: self, Out: cmd.OutOrStdout(), Clock: clock.System{}}
	ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
	defer cancel()
	return fn(ctx, in)
}

// postInstall waits for the host agent and reports health.
func postInstall(ctx context.Context, out io.Writer, cfg install.Config) error {
	var c *apiclient.Client
	// the host agent starts on the first connection; give it about 20 s
	wait := retry.Policy{Attempts: 100, Base: 200 * time.Millisecond, Max: 200 * time.Millisecond}
	err := retry.Do(ctx, wait, func(error) bool { return true }, func() (err error) {
		if c, err = apiclient.Dial(cfg.Socket); err != nil {
			return err
		}
		if err = c.Call(api.OpSystemHealth, api.Empty{}, &api.HealthResult{}); err != nil {
			c.Close()
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("daemon did not answer after install: %w", err)
	}
	defer c.Close()
	var h api.HealthResult
	if err := c.Call(api.OpSystemHealth, struct{}{}, &h); err != nil {
		return err
	}
	fmt.Fprintf(out, "health: unfinished=%d audit=%s\n", h.Unfinished, h.AuditChain)
	return sealMasterKey(c, out, cfg)
}

// sealMasterKey has the host agent seal the control service's master key once
// (web section only): a cred.seal generate plan, so the key is drawn and
// sealed inside the host agent. An existing key is kept (the rows ctl.db
// sealed under it stay readable); airctl system control rekey replaces it.
func sealMasterKey(c *apiclient.Client, out io.Writer, cfg install.Config) error {
	if cfg.Web == nil {
		return nil
	}
	file := install.MasterKeyFile(cfg)
	if _, err := os.Lstat(file); err == nil {
		fmt.Fprintf(out, "CTL master key kept: %s\n", file)
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var st api.PlanStatus
	if err := c.Call(api.OpPlanApply, install.MasterKeyPlan("install:ctl-master:"+ids.Random{Clock: clock.System{}}.New()), &st); err != nil {
		return fmt.Errorf("seal the CTL master key: %w", err)
	}
	fmt.Fprintf(out, "CTL master key sealed: %s (operation %s)\n", file, st.OpID)
	return nil
}
