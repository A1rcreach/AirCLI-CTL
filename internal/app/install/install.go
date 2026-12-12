// Package install is the local host use case behind `airctl admin
// install|uninstall|rollback` (not an API operation). It runs as root in
// the admin command, only through ports: every install first snapshots
// what it is about to change (binary link, units, configuration, layout
// modes), so rollback restores the previous release byte for byte — or,
// after a first install, leaves the host uninstalled. Data and the
// database are never touched. Migrating from other software is a manual,
// documented step (docs/operations/manual-migration.md).
package install

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Fixed host paths.
const (
	LibDir  = "/usr/local/lib/airctl"
	BinLink = "/usr/local/bin/airctl"
	EtcDir  = "/etc/airctl"
)

// BinaryPath is where a release is installed.
func BinaryPath(release string) string { return path.Join(LibDir, "airctl-"+release) }

// Allowed are the locations an installer for cfg (kept at configPath)
// may modify.
func Allowed(cfg Config, configPath string) []string {
	return []string{cfg.Root, cfg.UnitDir, LibDir, EtcDir, path.Dir(BinLink), path.Dir(configPath)}
}

// SnapshotDir is where release snapshots are kept.
func SnapshotDir(cfg Config) string {
	return path.Join(layout.Layout{Root: cfg.Root}.State(), "releases")
}

// Installer performs host-level release operations.
type Installer struct {
	Units      port.UnitControl
	Directory  port.Directory
	Users      port.UserAdmin
	Groups     port.GroupAdmin
	Files      port.Files
	Snapshots  port.Snapshots
	Config     Config // used when ConfigPath does not exist yet
	ConfigPath string
	Release    string // the release being installed (the running binary's)
	Binary     []byte // the running binary's content
	Out        io.Writer
	Clock      port.Clock
}

func (in *Installer) say(format string, a ...any) { fmt.Fprintf(in.Out, format+"\n", a...) }

func (in *Installer) layout() layout.Layout { return layout.Layout{Root: in.Config.Root} }

func (in *Installer) unitPath(u string) string { return path.Join(in.Config.UnitDir, u) }

// MasterKeyFile is where the daemon seals the CTL service's master key.
func MasterKeyFile(cfg Config) string {
	return layout.Layout{Root: cfg.Root}.CredFile(api.CTLMasterKeyOwner, api.CTLMasterKey)
}

// MasterKeyDropIn is the drop-in of the CTL unit that loads the master
// key ("" without a web section).
func MasterKeyDropIn(cfg Config) string {
	if cfg.Web == nil {
		return ""
	}
	return path.Join(cfg.UnitDir, cfg.Web.CTLUnit+".d", "airctl-master-key.conf")
}

// RenderMasterKeyDropIn renders that drop-in: systemd decrypts the
// sealed key into the CTL service's $CREDENTIALS_DIRECTORY at start.
func RenderMasterKeyDropIn(cfg Config) string {
	return "[Service]\nLoadCredentialEncrypted=" + api.CTLMasterKey + ":" + MasterKeyFile(cfg) + "\n"
}

// MasterKeyPlan is the plan that seals a fresh master key (key: a
// one-time idempotency key); the daemon draws the key itself, so its
// value never leaves the daemon.
func MasterKeyPlan(key string) api.Plan {
	payload, _ := json.Marshal(api.CredSeal{Generate: &api.CredGenerate{Bytes: api.CTLMasterKeySize}})
	return api.Plan{RequestID: key, Key: key, Subject: api.CTLMasterKey,
		Steps: []api.Step{{Intent: api.IntentCredSeal, Target: api.CTLMasterKeyOwner + "/" + api.CTLMasterKey, Payload: payload}}}
}

// touched lists every file the install may replace or create.
func (in *Installer) touched() (files, dirs []string) {
	files = append(files, in.unitPath(SocketUnit), in.unitPath(ServiceUnit), BinLink, in.ConfigPath, BinaryPath(in.Release))
	if d := MasterKeyDropIn(in.Config); d != "" {
		files = append(files, d)
	}
	l := in.layout()
	dirs = []string{l.Root, l.System(), l.State(), l.Secrets(), l.Creds(), l.Archives(), LibDir, EtcDir}
	for _, k := range kinds() {
		dirs = append(dirs, l.Kind(k))
	}
	return files, dirs
}

// kinds are the service kind directories, sorted.
func kinds() []string {
	return slices.Sorted(maps.Keys(machine.ServiceKinds))
}

func (in *Installer) unitStates(ctx context.Context, units []string) []port.UnitState {
	var out []port.UnitState
	for _, u := range units {
		st, err := in.Units.Status(ctx, u)
		if err != nil || st.LoadState == "not-found" {
			continue
		}
		out = append(out, port.UnitState{Unit: u, Active: st.ActiveState == "active", Enabled: st.UnitFileState == "enabled"})
	}
	return out
}

// loadConfig prefers the configuration already on the host.
func (in *Installer) loadConfig() error {
	b, _, err := in.Files.ReadFile(in.ConfigPath, 64<<10)
	switch {
	case err == nil:
		c, err := ParseConfig(b)
		if err != nil {
			return err
		}
		in.Config = c
	case !errors.Is(err, fault.NotFound) && !isNotExist(err):
		return err
	}
	return in.Config.Validate()
}

// Install installs (or upgrades to) the running binary.
func (in *Installer) Install(ctx context.Context) (*port.Manifest, error) {
	if err := validate.Version(in.Release); err != nil {
		return nil, err
	}
	if len(in.Binary) == 0 {
		return nil, errors.New("no binary to install")
	}
	if err := in.loadConfig(); err != nil {
		return nil, err
	}
	opsGroup, err := in.ensureOps(ctx)
	if err != nil {
		return nil, err
	}
	socketGroup, err := in.socketGroup()
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(in.Binary)

	// 1. snapshot everything about to change (the state directory must
	// exist to hold it)
	l := in.layout()
	for _, d := range []struct {
		p    string
		mode uint32
	}{{l.Root, layout.RootMode}, {l.System(), layout.SystemMode}, {l.State(), layout.StateMode}} {
		if ok, _ := in.Files.Exists(d.p); !ok {
			if err := in.ensureDir(d.p, d.mode, 0); err != nil {
				return nil, err
			}
		}
	}
	files, dirs := in.touched()
	m, err := in.Snapshots.Take(in.Release, in.Clock.Now(), files, dirs, in.unitStates(ctx, []string{SocketUnit, ServiceUnit}))
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	in.say("snapshot %s (%d paths)", m.ID, len(m.Entries))

	// 2. layout
	if err := in.ensureLayout(int(opsGroup.GID)); err != nil {
		return m, err
	}

	// 3. binary, link, configuration
	if err := in.ensureDir(LibDir, 0o755, 0); err != nil {
		return m, err
	}
	bin := BinaryPath(in.Release)
	if err := in.Files.WriteFile(bin, in.Binary, 0o755, 0, 0); err != nil {
		return m, err
	}
	in.say("binary %s sha256 %s", bin, hex.EncodeToString(sum[:]))
	if err := in.Files.Symlink(bin, BinLink); err != nil {
		return m, err
	}
	if err := in.ensureDir(EtcDir, 0o755, 0); err != nil {
		return m, err
	}
	cfg, _ := json.MarshalIndent(in.Config, "", "  ")
	if err := in.Files.WriteFile(in.ConfigPath, append(cfg, '\n'), 0o600, 0, 0); err != nil {
		return m, err
	}

	// 4. units, over D-Bus
	svc, err := RenderService(bin, in.ConfigPath)
	if err != nil {
		return m, err
	}
	if err := in.Files.WriteFile(in.unitPath(SocketUnit), []byte(RenderSocket(in.Config.Socket, socketGroup)), 0o644, 0, 0); err != nil {
		return m, err
	}
	if err := in.Files.WriteFile(in.unitPath(ServiceUnit), []byte(svc), 0o644, 0, 0); err != nil {
		return m, err
	}
	if d := MasterKeyDropIn(in.Config); d != "" {
		if err := in.ensureDir(path.Dir(d), 0o755, 0); err != nil {
			return m, err
		}
		if err := in.Files.WriteFile(d, []byte(RenderMasterKeyDropIn(in.Config)), 0o644, 0, 0); err != nil {
			return m, err
		}
	}
	if err := in.Units.DaemonReload(ctx); err != nil {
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
	in.say("installed airctl %s; %s and %s enabled and running", in.Release, SocketUnit, ServiceUnit)
	return m, nil
}

// ensureOps creates the shared ops account on a fresh host: a no-login
// user whose primary group is the ops group.
func (in *Installer) ensureOps(ctx context.Context) (account.Group, error) {
	if _, err := in.Directory.User(in.Config.OpsUser); errors.Is(err, fault.NotFound) {
		if err := in.Users.CreateUser(ctx, in.Config.OpsUser); err != nil {
			return account.Group{}, fmt.Errorf("create ops user: %w", err)
		}
		if err := in.Users.SetShell(ctx, in.Config.OpsUser, validate.NoLoginShell); err != nil {
			return account.Group{}, err
		}
		in.say("created user %s", in.Config.OpsUser)
	} else if err != nil {
		return account.Group{}, err
	}
	if _, err := in.Directory.Group(in.Config.OpsGroup); errors.Is(err, fault.NotFound) {
		if err := in.Groups.CreateGroup(ctx, in.Config.OpsGroup); err != nil {
			return account.Group{}, err
		}
		if err := in.Groups.AddMember(ctx, in.Config.OpsGroup, in.Config.OpsUser); err != nil {
			return account.Group{}, err
		}
	}
	return in.Directory.Group(in.Config.OpsGroup)
}

func (in *Installer) ensureDir(p string, mode uint32, gid int) error {
	if err := in.Files.EnsureDir(p, mode, 0, gid); err != nil {
		return err
	}
	return in.Files.SetOwnerMode(p, mode, 0, gid)
}

func (in *Installer) ensureLayout(opsGID int) error {
	l := in.layout()
	type step struct {
		p    string
		mode uint32
		gid  int
	}
	steps := []step{{l.Root, layout.RootMode, opsGID}, {l.System(), layout.SystemMode, 0}, {l.State(), layout.StateMode, 0},
		{l.Secrets(), layout.StateMode, 0}, {l.Creds(), layout.StateMode, 0}, {l.Archives(), layout.BackupsMode, opsGID}}
	for _, k := range kinds() {
		steps = append(steps, step{l.Kind(k), layout.KindMode, opsGID})
	}
	for _, s := range steps {
		if err := in.ensureDir(s.p, s.mode, s.gid); err != nil {
			return err
		}
	}
	return nil
}

// Uninstall stops and removes airctl's units and command link. Data,
// configuration, installed releases and snapshots stay.
func (in *Installer) Uninstall(ctx context.Context) error {
	for _, u := range []string{ServiceUnit, SocketUnit} {
		if st, err := in.Units.Status(ctx, u); err == nil && st.LoadState != "not-found" {
			if _, err := in.Units.Stop(ctx, u); err != nil {
				return err
			}
			if err := in.Units.Disable(ctx, u); err != nil {
				return err
			}
		}
		if err := in.Files.Remove(in.unitPath(u)); err != nil && !isNotExist(err) {
			return err
		}
	}
	if err := in.Files.Remove(BinLink); err != nil && !isNotExist(err) {
		return err
	}
	if d := MasterKeyDropIn(in.Config); d != "" {
		if err := in.Files.Remove(d); err != nil && !isNotExist(err) {
			return err
		}
	}
	if err := in.Units.DaemonReload(ctx); err != nil {
		return err
	}
	in.say("airctl units and %s removed; data in %s kept", BinLink, in.Config.Root)
	return nil
}

// Rollback restores the installation captured by snapshot id ("" = the
// newest): the previous release, or no release at all after a first
// install. Data and the database are never touched.
func (in *Installer) Rollback(ctx context.Context, id string) (*port.Manifest, error) {
	_ = in.loadConfig()
	m, err := in.Snapshots.Load(id)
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
	for _, dirs := range []bool{true, false} {
		for _, e := range m.Entries {
			if (e.Kind == port.SnapDir) != dirs {
				continue
			}
			if err := in.Snapshots.Restore(m, e); err != nil {
				return m, fmt.Errorf("restore %s: %w", e.Path, err)
			}
		}
	}
	if err := in.Units.DaemonReload(ctx); err != nil {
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
	if err := in.Snapshots.Retire(m.ID); err != nil {
		return m, err
	}
	in.say("rolled back to the installation before %s", m.ID)
	return m, nil
}

// socketGroup is the group owning api.sock: the actual primary group of
// the CTL service's account (looked up by its gid) when the web section
// is present, else root (only root may connect). A missing account or
// primary group fails the install: the socket would otherwise lock the
// CTL service out.
func (in *Installer) socketGroup() (string, error) {
	if in.Config.Web == nil {
		return "root", nil
	}
	name := in.Config.Web.DelegateUser
	u, err := in.Directory.User(name)
	if err != nil {
		return "", fmt.Errorf("web.delegate_user %q: the CTL service account does not exist (create it before installing): %w", name, err)
	}
	groups, err := in.Directory.Groups()
	if err != nil {
		return "", err
	}
	for _, g := range groups {
		if g.GID == u.GID {
			return g.Name, nil
		}
	}
	return "", fmt.Errorf("web.delegate_user %q: its primary group (gid %d) does not exist", name, u.GID)
}
