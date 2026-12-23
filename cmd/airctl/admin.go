package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/spf13/cobra"

	"github.com/A1rcreach/AirCLI-CTL/internal/adapter/snapshot"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/install"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/caddy"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/files"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/passwd"
	"github.com/A1rcreach/AirCLI-CTL/internal/host/systemd"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
)

func adminCmd() *cobra.Command {
	c := &cobra.Command{Use: "admin", Short: "install, uninstall or roll back airctl on this host (root only, local)"}
	var root string
	c.PersistentFlags().StringVar(&root, "root", installRoot(), "AirCreach root: everything AirCreach keeps lives below it, its configuration in <root>/.airctl/etc")
	_ = c.PersistentFlags().MarkHidden("root")
	var opt installOptions
	inst := &cobra.Command{Use: "install", Short: "install or upgrade to this binary (with the gateway module and the initial administrator)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := checkAdminUser(opt.adminUser); err != nil {
				return err
			}
			var password []byte
			if opt.adminPasswordStdin {
				var err error
				if password, err = readAdminPassword(cmd.InOrStdin()); err != nil {
					return err
				}
			}
			return withInstaller(cmd, root, func(ctx context.Context, in *install.Installer) error {
				out := cmd.OutOrStdout()
				in.GatewayHTTP, in.GatewayHTTPS = opt.gatewayHTTP, opt.gatewayHTTPS
				cfg, err := in.Effective()
				if err != nil {
					return err
				}
				// the gateway program first: a failed download changes nothing
				if err := ensureGatewayProgram(ctx, out, cfg, opt); err != nil {
					return err
				}
				if _, err := in.Install(ctx); err != nil {
					return err
				}
				if err := postInstall(ctx, out, in.Config); err != nil {
					return err
				}
				started, err := in.StartControl(ctx)
				if err != nil || in.Config.Web == nil {
					return err
				}
				if !started {
					fmt.Fprintf(out, "initial administrator: created once the control service runs (airctl admin install again)\n")
					return nil
				}
				return bootstrapAdmin(ctx, out, layout.Layout{Root: in.Config.Root}, opt.adminUser, password)
			})
		}}
	inst.Flags().StringVar(&opt.adminUser, "admin-user", DefaultAdminUser, "name of the initial administrator a fresh account store gets")
	inst.Flags().BoolVar(&opt.adminPasswordStdin, "admin-password-stdin", false, "read the initial administrator's password from stdin (default: generate one into <root>/.airctl/secrets/admin-initial-password)")
	inst.Flags().StringVar(&opt.gatewayHTTP, "gateway-http", "", "gateway module HTTP address, host:port or :port (web.gateway_listen.http)")
	inst.Flags().StringVar(&opt.gatewayHTTPS, "gateway-https", "", "gateway module HTTPS address, host:port or :port, e.g. :320 (web.gateway_listen.https)")
	inst.Flags().StringVar(&opt.gatewaySource, "gateway-source", "", "fetch the gateway program from this https URL or local directory instead of the official release (still verified)")
	inst.Flags().StringVar(&opt.gatewayProgram, "gateway-program", "", "use this gateway program you provide (offline hosts; nothing is downloaded)")
	uninstall := &cobra.Command{Use: "uninstall", Short: "stop and remove the units and command link; keep data", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withInstaller(cmd, root, func(ctx context.Context, in *install.Installer) error { return in.Uninstall(ctx) })
		}}
	var snap string
	rollback := &cobra.Command{Use: "rollback", Short: "go back to the previous release (or uninstalled, after a first install)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withInstaller(cmd, root, func(ctx context.Context, in *install.Installer) error {
				_, err := in.Rollback(ctx, snap)
				return err
			})
		}}
	rollback.Flags().StringVar(&snap, "snapshot", "", "snapshot id (default: newest)")
	c.AddCommand(inst, uninstall, rollback, doctorCmd(), adminBackupCmd(), adminRestoreCmd())
	return c
}

func withInstaller(cmd *cobra.Command, root string, fn func(context.Context, *install.Installer) error) error {
	if os.Geteuid() != 0 {
		return errors.New("airctl admin must run as root")
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return fmt.Errorf("--root %s: want an absolute clean path", root)
	}
	cfg := install.DefaultConfig()
	cfg.Root = root
	reader := &files.Root{}
	config := layout.Layout{Root: root}.Config()
	if c, err := install.LoadConfig(reader, config); err == nil {
		if c.Root != root {
			return fmt.Errorf("%s: field %q is %s; the configuration lives in its own tree (%s)", config, "root", c.Root, root)
		}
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
	in := &install.Installer{Units: units, Directory: acc, Users: acc, Groups: acc, Config: cfg,
		Files: &files.Root{Allowed: install.Allowed(cfg)}, Snapshots: &snapshot.Store{Dir: install.SnapshotDir(cfg)},
		Release: version, Binary: self, Out: cmd.OutOrStdout(), Clock: clock.System{}}
	ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
	defer cancel()
	return fn(ctx, in)
}

// postInstall waits for the host agent and reports health.
func postInstall(ctx context.Context, out io.Writer, cfg install.Config) error {
	var c *apiclient.Client
	// the host agent starts on the first connection; give it about 20 s
	wait := resilience.Policy{Attempts: 100, Base: 200 * time.Millisecond, Max: 200 * time.Millisecond}
	err := resilience.Do(ctx, wait, func(error) bool { return true }, func() (err error) {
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

// installOptions are admin install's flags.
type installOptions struct {
	adminUser          string
	adminPasswordStdin bool
	gatewayHTTP        string
	gatewayHTTPS       string
	gatewaySource      string
	gatewayProgram     string
}

// ensureGatewayProgram puts the gateway module's program in place when
// the module is on (web.gateway_listen): the program in force is the
// control service's gateway.program (its ctl-service.json, when it
// exists), else the managed default in AirCreach's tree. A managed
// program (in <root>/.airctl/programs) is fetched and verified when it is
// missing or another build; a program the operator provides
// (--gateway-program, or gateway.program elsewhere) is only held to the
// trust rule. Nothing outside the managed directory is ever written.
func ensureGatewayProgram(ctx context.Context, out io.Writer, cfg install.Config, opt installOptions) error {
	if cfg.Web == nil || cfg.Web.GatewayListen == nil {
		if opt.gatewaySource != "" || opt.gatewayProgram != "" {
			return errors.New("--gateway-source and --gateway-program need the gateway module: set web.gateway_listen (or --gateway-http and --gateway-https)")
		}
		return nil
	}
	l := layout.Layout{Root: cfg.Root}
	ctlConfig, managed := l.CTLServiceConfig(), l.GatewayProgram()
	gw := ctlserver.GatewayConfig{}
	if b, err := os.ReadFile(ctlConfig); err == nil {
		c, err := ctlserver.Parse(b)
		if err != nil {
			return fmt.Errorf("%s: %w", ctlConfig, err)
		}
		if c.Gateway != nil {
			gw = *c.Gateway
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	named := gw.Program
	if p := opt.gatewayProgram; p != "" {
		if named != "" && named != p {
			return fmt.Errorf("--gateway-program %s: %s names gateway.program %s", p, ctlConfig, gw.Program)
		}
		gw.Program = p
		if gw.Managed(managed) {
			return fmt.Errorf("--gateway-program %s: %s holds the programs AirCreach manages; give a program elsewhere", p, l.Programs())
		}
	}
	program := gw.ProgramPath(managed)
	if !gw.Managed(managed) {
		if opt.gatewaySource != "" {
			return fmt.Errorf("--gateway-source: the gateway program %s is yours, not AirCreach's (%s)", program, l.Programs())
		}
		if err := trusted(program); err != nil {
			return err
		}
		fmt.Fprintf(out, "gateway program %s: provided by you (nothing downloaded)\n", program)
		if named == "" {
			fmt.Fprintf(out, "gateway program: name it as gateway.program in %s\n", ctlConfig)
		}
		return nil
	}
	pi := caddy.ProgramInstaller{Release: caddy.Pinned, Platform: runtime.GOOS + "/" + runtime.GOARCH, Source: opt.gatewaySource,
		Client: &http.Client{Timeout: 4 * time.Minute}, UID: 0, GID: 0}
	st, err := pi.Ensure(ctx, program)
	if err != nil {
		return fmt.Errorf("gateway module: %w (offline: --gateway-source DIR holding %s, or --gateway-program FILE)", err, caddy.Pinned.ArchiveName(pi.Platform))
	}
	if st.Installed {
		fmt.Fprintf(out, "gateway program %s: AirCreach gateway build %s installed (sha256 %s, from %s)\n", program, st.Version, st.SHA256, st.Source)
	} else {
		fmt.Fprintf(out, "gateway program %s: AirCreach gateway build %s in place\n", program, st.Version)
	}
	return trusted(program)
}

// bootstrapAdmin gives a fresh control service its initial administrator
// over its local socket (root is an administrator there); a generated
// password is left in the tree's secrets directory (layout.InitialPassword).
func bootstrapAdmin(ctx context.Context, out io.Writer, l layout.Layout, user string, password []byte) error {
	socket := ctlserver.LocalSocket
	if b, err := os.ReadFile(l.CTLServiceConfig()); err == nil {
		if c, err := ctlserver.Parse(b); err == nil {
			socket = c.LocalSocketPath()
		}
	}
	var c *apiclient.Client
	wait := resilience.Policy{Attempts: 100, Base: 200 * time.Millisecond, Max: 200 * time.Millisecond}
	err := resilience.Do(ctx, wait, func(error) bool { return true }, func() (err error) {
		if c, err = apiclient.Dial(socket); err != nil {
			return err
		}
		if err = c.Call(api.OpIdentityWhoami, api.Empty{}, &api.WhoamiResult{}); err != nil {
			c.Close()
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("initial administrator: the control service did not answer on %s: %w", socket, err)
	}
	defer c.Close()
	return adminBootstrap{User: user, Password: password, PasswordFile: l.InitialPassword(), Out: out,
		WriteFile: func(p string, data []byte) error { return fsx.WriteFileAt(p, data, 0o600, 0, 0) },
		Secret:    ids.Random{Clock: clock.System{}}.Secret}.run(c)
}
