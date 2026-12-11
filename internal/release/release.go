// Package release installs, upgrades, uninstalls and rolls back airctl on
// a host. It runs locally as root (airctl admin …), never through the
// daemon. Every install first snapshots everything it is about to change —
// including the Python implementation's artifacts — so rollback restores
// the previous installation byte for byte.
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
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/platform/execx"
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
	// Visudo validates the sudoers tree after legacy rules are removed.
	Visudo string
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
	files = append(files, LegacyFiles...)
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
	if _, err := in.Accounts.User(in.Config.OpsUser); err != nil {
		return nil, fmt.Errorf("ops user %s: %w", in.Config.OpsUser, err)
	}
	opsGroup, err := in.Accounts.Group(in.Config.OpsGroup)
	if err != nil {
		return nil, fmt.Errorf("ops group %s: %w", in.Config.OpsGroup, err)
	}
	self, err := os.ReadFile(in.Self)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(self)

	// 1. snapshot everything about to change
	files, dirs := in.touched()
	units := append(append([]string{}, LegacyUnits...), SocketUnit, ServiceUnit)
	m, err := in.snapshots().prepare(in, files, dirs, in.unitStates(ctx, units))
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	in.say("snapshot %s (%d paths)", m.ID, len(m.Entries))

	// 2. retire the legacy broker and its sudoers rules (D3)
	if err := in.stopLegacy(ctx); err != nil {
		return m, err
	}
	for _, f := range LegacyFiles {
		if err := fsx.RemoveAt(f); err != nil {
			return m, err
		}
	}
	if _, err := execx.Run(ctx, []string{in.Visudo, "-cq"}, execx.Options{}); err != nil {
		return m, fmt.Errorf("sudoers no longer valid after removing legacy rules: %w", err)
	}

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

func (in *Installer) stopLegacy(ctx context.Context) error {
	var list []string
	list = append(list, LegacyUnits...)
	if ents, err := in.Units.List(ctx, LegacyUnitGlob); err == nil {
		for _, e := range ents {
			list = append(list, e.Name)
		}
	}
	for _, u := range list {
		st, err := in.Units.Status(ctx, u)
		if err != nil || st.LoadState == "not-found" {
			continue
		}
		if _, err := in.Units.Stop(ctx, u); err != nil {
			return err
		}
		if err := in.Units.Disable(ctx, u); err != nil && !strings.Contains(err.Error(), "not found") {
			return err
		}
		in.say("stopped legacy unit %s", u)
	}
	return nil
}

func renameInto(d *fsx.Dir, name, sub string) error {
	return unix.Renameat(d.FD(), name, d.FD(), sub+"/"+name)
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
// newest). The daemon's database is moved aside, not deleted.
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
	// Rolling back to a pre-Go installation: the database belongs to the
	// release being removed. Between Go versions it stays (same schema).
	for _, e := range m.Entries {
		if e.Path == in.unitPath(ServiceUnit) && e.Kind == KindAbsent {
			if err := in.asideDB(m.ID); err != nil {
				return m, err
			}
		}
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

// asideDB moves the database (and journal material) into
// <state>/rolled-back-<id>/ so a later install starts from a clean import.
func (in *Installer) asideDB(id string) error {
	l := in.layout()
	st, err := fsx.OpenDir(l.State())
	if err != nil {
		return err
	}
	defer st.Close()
	aside := "rolled-back-" + id
	moved := false
	for _, n := range []string{"airctl.db", "airctl.db-wal", "airctl.db-shm", path.Base(l.OpBackups())} {
		if _, err := st.Lstat(n); err != nil {
			continue
		}
		if !moved {
			d, _, err := st.EnsureDir(aside, 0o700, 0, 0)
			if err != nil {
				return err
			}
			d.Close()
			moved = true
		}
		if err := renameInto(st, n, aside); err != nil {
			return err
		}
	}
	if moved {
		in.say("database moved to %s", path.Join(l.State(), aside))
	}
	return nil
}
