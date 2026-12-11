// Package release installs, upgrades, uninstalls and rolls back airctl on
// a host. It runs locally as root (airctl admin …), never through the
// daemon. Every install first snapshots the files it is about to change
// (binary link, units, configuration, layout modes), so rollback restores
// the previous Go release byte for byte — or, after a first install,
// leaves the host uninstalled. It knows nothing about other software that
// may be on the host; migrating from it is a manual, documented step.
package release

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/fsx"
)

// Fixed host paths.
const (
	LibDir  = "/usr/local/lib/airctl"
	BinLink = "/usr/local/bin/airctl"
	EtcDir  = "/etc/airctl"
)

// Installer performs host-level release operations.
type Installer struct {
	Units      ports.Units
	Accounts   ports.Accounts
	Config     Config // used when ConfigPath does not exist yet
	ConfigPath string
	Version    string
	Self       string // the running binary (/proc/self/exe)
	Out        io.Writer
	Now        func() time.Time
}

func (in *Installer) say(format string, a ...any) { fmt.Fprintf(in.Out, format+"\n", a...) }

func (in *Installer) layout() layout.Layout { return layout.Layout{Root: in.Config.Root} }

func (in *Installer) snapshots() *Snapshots {
	return &Snapshots{Dir: path.Join(in.layout().State(), "releases")}
}

// BinaryPath is where a version is installed.
func BinaryPath(version string) string { return path.Join(LibDir, "airctl-"+version) }

func (in *Installer) unitPath(u string) string { return path.Join(in.Config.UnitDir, u) }

// touched lists every file the install may replace or create.
func (in *Installer) touched() (files, dirs []string) {
	files = append(files, in.unitPath(SocketUnit), in.unitPath(ServiceUnit), BinLink, in.ConfigPath, BinaryPath(in.Version))
	l := in.layout()
	dirs = []string{l.Root, l.System(), l.State(), l.Archives(), LibDir, EtcDir}
	for _, k := range []string{"server", "workspace", "agents", "container", "system"} {
		dirs = append(dirs, l.Kind(k))
	}
	return files, dirs
}

func (in *Installer) unitStates(ctx context.Context, units []string) []UnitState {
	var out []UnitState
	for _, u := range units {
		st, err := in.Units.Status(ctx, u)
		if err != nil || st.LoadState == "not-found" {
			continue
		}
		out = append(out, UnitState{Unit: u, Active: st.ActiveState == "active",
			Enabled: st.UnitFileState == "enabled"})
	}
	return out
}

// Install installs (or upgrades to) the running binary.
func (in *Installer) Install(ctx context.Context) (*Manifest, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("admin install must run as root")
	}
	if err := validate.Version(in.Version); err != nil {
		return nil, err
	}
	if b, _, err := fsx.ReadFileAt(in.ConfigPath, 64<<10); err == nil {
		if c, err := parseConfig(b); err != nil {
			return nil, err
		} else {
			in.Config = c
		}
	} else if !fsx.IsNotExist(err) {
		return nil, err
	}
	if err := in.Config.Validate(); err != nil {
		return nil, err
	}
	opsGroup, err := in.ensureOps(ctx)
	if err != nil {
		return nil, err
	}
	self, err := os.ReadFile(in.Self)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(self)

	// 1. snapshot everything about to change
	files, dirs := in.touched()
	m, err := in.snapshots().prepare(in, files, dirs, in.unitStates(ctx, []string{SocketUnit, ServiceUnit}))
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	in.say("snapshot %s (%d paths)", m.ID, len(m.Entries))

	// 3. layout
	if err := in.ensureLayout(int(opsGroup.GID)); err != nil {
		return m, err
	}

	// 4. binary, link, configuration
	if err := ensureDirAt(LibDir, 0o755); err != nil {
		return m, err
	}
	bin := BinaryPath(in.Version)
	if err := fsx.WriteFileAt(bin, self, 0o755, 0, 0); err != nil {
		return m, err
	}
	in.say("binary %s sha256 %s", bin, hex.EncodeToString(sum[:]))
	d, name, err := fsx.OpenParent(BinLink)
	if err != nil {
		return m, err
	}
	err = d.Symlink(bin, name)
	d.Close()
	if err != nil {
		return m, err
	}
	if err := ensureDirAt(EtcDir, 0o755); err != nil {
		return m, err
	}
	cfg, _ := json.MarshalIndent(in.Config, "", "  ")
	if err := fsx.WriteFileAt(in.ConfigPath, append(cfg, '\n'), 0o644, 0, 0); err != nil {
		return m, err
	}

	// 5. units
	svc, err := RenderService(bin, in.ConfigPath)
	if err != nil {
		return m, err
	}
	if err := fsx.WriteFileAt(in.unitPath(SocketUnit), []byte(RenderSocket(in.Config.Socket)), 0o644, 0, 0); err != nil {
		return m, err
	}
	if err := fsx.WriteFileAt(in.unitPath(ServiceUnit), []byte(svc), 0o644, 0, 0); err != nil {
		return m, err
	}
	if err := in.Units.Reload(ctx); err != nil {
		return m, err
	}
	for _, u := range []string{SocketUnit, ServiceUnit} {
		if err := in.Units.Enable(ctx, u); err != nil {
			return m, err
		}
	}
	if _, err := in.Units.Start(ctx, SocketUnit); err != nil {
		return m, err
	}
	if _, err := in.Units.Restart(ctx, ServiceUnit); err != nil {
		return m, fmt.Errorf("airctl.service did not start (see journalctl -u airctl.service): %w", err)
	}
	in.say("installed airctl %s; %s and %s enabled and running", in.Version, SocketUnit, ServiceUnit)
	return m, nil
}

// ensureOps creates the shared ops account on a fresh host: a no-login
// user whose primary group is the ops group.
func (in *Installer) ensureOps(ctx context.Context) (account.Group, error) {
	if _, err := in.Accounts.User(in.Config.OpsUser); errors.Is(err, ports.ErrNotFound) {
		if err := in.Accounts.CreateUser(ctx, in.Config.OpsUser); err != nil {
			return account.Group{}, fmt.Errorf("create ops user: %w", err)
		}
		if err := in.Accounts.SetShell(ctx, in.Config.OpsUser, account.NoLoginShell); err != nil {
			return account.Group{}, err
		}
		in.say("created user %s", in.Config.OpsUser)
	} else if err != nil {
		return account.Group{}, err
	}
	if _, err := in.Accounts.Group(in.Config.OpsGroup); errors.Is(err, ports.ErrNotFound) {
		if err := in.Accounts.CreateGroup(ctx, in.Config.OpsGroup); err != nil {
			return account.Group{}, err
		}
		if err := in.Accounts.AddMember(ctx, in.Config.OpsGroup, in.Config.OpsUser); err != nil {
			return account.Group{}, err
		}
	}
	return in.Accounts.Group(in.Config.OpsGroup)
}

func parseConfig(b []byte) (Config, error) {
	c := DefaultConfig()
	if err := decodeStrict(b, &c); err != nil {
		return c, err
	}
	return c, c.Validate()
}

// prepare takes the snapshot for an install.
func (s *Snapshots) prepare(in *Installer, files, dirs []string, units []UnitState) (*Manifest, error) {
	l := in.layout()
	for _, d := range []string{l.Root, l.System(), l.State()} {
		if ok, _ := fsx.Exists(d); !ok {
			if err := ensureDirAt(d, map[string]uint32{l.Root: layout.RootMode, l.System(): layout.SystemMode, l.State(): layout.StateMode}[d]); err != nil {
				return nil, err
			}
		}
	}
	return s.Take(in.Version, in.Now(), files, dirs, units)
}

func ensureDirAt(abs string, mode uint32) error {
	return ensureDirOwned(abs, mode, 0, 0)
}

func ensureDirOwned(abs string, mode uint32, uid, gid int) error {
	parent, name, err := fsx.OpenParent(abs)
	if err != nil {
		return err
	}
	defer parent.Close()
	d, _, err := parent.EnsureDir(name, mode, uid, gid)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.SetOwnerMode(mode, uid, gid)
}

func (in *Installer) ensureLayout(opsGID int) error {
	l := in.layout()
	steps := []struct {
		p    string
		mode uint32
		gid  int
	}{
		{l.Root, layout.RootMode, opsGID},
		{l.System(), layout.SystemMode, 0},
		{l.State(), layout.StateMode, 0},
		{l.Archives(), layout.BackupsMode, opsGID},
	}
	for _, k := range []string{"server", "workspace", "agents", "container", "system"} {
		steps = append(steps, struct {
			p    string
			mode uint32
			gid  int
		}{l.Kind(k), layout.KindMode, opsGID})
	}
	for _, s := range steps {
		if err := ensureDirOwned(s.p, s.mode, 0, s.gid); err != nil {
			return err
		}
	}
	return nil
}

// Uninstall stops and removes airctl's units and command link. Data,
// configuration, installed versions and snapshots stay.
func (in *Installer) Uninstall(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errors.New("admin uninstall must run as root")
	}
	for _, u := range []string{ServiceUnit, SocketUnit} {
		if st, err := in.Units.Status(ctx, u); err == nil && st.LoadState != "not-found" {
			if _, err := in.Units.Stop(ctx, u); err != nil {
				return err
			}
			if err := in.Units.Disable(ctx, u); err != nil {
				return err
			}
		}
		if err := fsx.RemoveAt(in.unitPath(u)); err != nil {
			return err
		}
	}
	if err := fsx.RemoveAt(BinLink); err != nil {
		return err
	}
	if err := in.Units.Reload(ctx); err != nil {
		return err
	}
	in.say("airctl units and %s removed; data in %s kept", BinLink, in.Config.Root)
	return nil
}

// Rollback restores the installation captured by snapshot id ("" = the
// newest): the previous Go release, or no release at all after a first
// install. Data and the database are never touched.
func (in *Installer) Rollback(ctx context.Context, id string) (*Manifest, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("admin rollback must run as root")
	}
	if b, _, err := fsx.ReadFileAt(in.ConfigPath, 64<<10); err == nil {
		if c, err := parseConfig(b); err == nil {
			in.Config = c
		}
	}
	s := in.snapshots()
	m, err := s.Load(id)
	if err != nil {
		return nil, err
	}
	for _, u := range []string{ServiceUnit, SocketUnit} {
		if st, err := in.Units.Status(ctx, u); err == nil && st.LoadState != "not-found" && st.ActiveState != "inactive" {
			if _, err := in.Units.Stop(ctx, u); err != nil {
				return m, err
			}
		}
		_ = in.Units.Disable(ctx, u)
	}
	// directories first (owners/modes), then files and links
	for _, pass := range []bool{true, false} {
		for _, e := range m.Entries {
			if (e.Kind == KindDir) != pass {
				continue
			}
			if err := s.restore(m, e); err != nil {
				return m, fmt.Errorf("restore %s: %w", e.Path, err)
			}
		}
	}
	if err := in.Units.Reload(ctx); err != nil {
		return m, err
	}
	for _, u := range m.Units {
		if u.Enabled {
			if err := in.Units.Enable(ctx, u.Unit); err != nil {
				return m, err
			}
		}
		if u.Active {
			if _, err := in.Units.Start(ctx, u.Unit); err != nil {
				return m, err
			}
		}
	}
	if err := s.Retire(m.ID); err != nil {
		return m, err
	}
	in.say("rolled back to the installation before %s", m.ID)
	return m, nil
}
