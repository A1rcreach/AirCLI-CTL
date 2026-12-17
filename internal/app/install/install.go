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
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// BinLink is the command link, the one AirCreach path outside the root
// besides the systemd units and the runtime sockets.
const BinLink = layout.BinLink

// BinaryPath is where a release is installed under .airctl/bin.
func BinaryPath(cfg Config, release string) string {
	return layout.Layout{Root: cfg.Root}.Binary(release)
}

// Allowed are the locations an installer for cfg may modify: its root
// (everything AirCreach keeps), the unit directory and the command link's
// directory.
func Allowed(cfg Config) []string {
	return []string{cfg.Root, cfg.UnitDir, path.Dir(BinLink)}
}

// SnapshotDir is where release snapshots are kept.
func SnapshotDir(cfg Config) string {
	return layout.Layout{Root: cfg.Root}.Releases()
}

// Installer performs host-level release operations.
type Installer struct {
	Units     spi.UnitControl
	Directory spi.Directory
	Users     spi.UserAdmin
	Groups    spi.GroupAdmin
	Files     spi.Files
	Snapshots port.Snapshots
	Config    Config // used when its root holds no configuration yet
	Release   string // the release being installed (the running binary's)
	Binary    []byte // the running binary's content
	Out       io.Writer
	Clock     clock.Clock
	// GatewayHTTP and GatewayHTTPS set web.gateway_listen in the
	// configuration Install writes ("" keeps the address in force).
	GatewayHTTP, GatewayHTTPS string
}

func (in *Installer) say(format string, a ...any) { fmt.Fprintf(in.Out, format+"\n", a...) }

func (in *Installer) layout() layout.Layout { return layout.Layout{Root: in.Config.Root} }

func (in *Installer) unitPath(u string) string { return path.Join(in.Config.UnitDir, u) }

// MasterKeyFile is where the host agent seals the control service's master key.
func MasterKeyFile(cfg Config) string {
	return layout.Layout{Root: cfg.Root}.CredFile(api.CTLMasterKeyOwner, api.CTLMasterKey)
}

// MasterKeyDropIn is the drop-in of the CTL unit that loads the master
// key ("" without a web section).
func MasterKeyDropIn(cfg Config) string {
	if cfg.Web == nil {
		return ""
	}
	return path.Join(cfg.UnitDir, cfg.Web.ControlUnit+".d", "airctl-master-key.conf")
}

// MasterKeyPlan is the plan that seals a fresh master key (key: a
// one-time idempotency key); the host agent draws the key itself, so its
// value never leaves the host agent.
func MasterKeyPlan(key string) api.Plan {
	payload, _ := json.Marshal(api.CredSeal{Generate: &api.CredGenerate{Bytes: api.CTLMasterKeySize}})
	return api.Plan{RequestID: key, Key: key, Subject: api.CTLMasterKey,
		Steps: []api.Step{{Intent: api.IntentCredSeal, Target: api.CTLMasterKeyOwner + "/" + api.CTLMasterKey, Payload: payload}}}
}

// GatewayDropIn is the CTL unit's drop-in that passes it the gateway
// sockets ("" without web.gateway_listen).
func GatewayDropIn(cfg Config) string {
	if cfg.Web == nil || cfg.Web.GatewayListen == nil {
		return ""
	}
	return path.Join(cfg.UnitDir, cfg.Web.ControlUnit+".d", "airctl-gateway.conf")
}

// gatewayUnits are the gateway socket units (none without
// web.gateway_listen).
// snapshotUnits are the units whose state a snapshot records and a
// rollback restores, in start order: the host agent's, the gateway
// sockets, then the control service (it requires the host agent).
func (in *Installer) snapshotUnits() []string {
	units := append([]string{SocketUnit, ServiceUnit}, in.gatewayUnits()...)
	if in.Config.Web != nil {
		units = append(units, in.Config.Web.ControlUnit)
	}
	return units
}

func (in *Installer) gatewayUnits() []string {
	if GatewayDropIn(in.Config) == "" {
		return nil
	}
	return []string{GatewayHTTPSocket, GatewayHTTPSSocket}
}

// touched lists every file the install may replace or create.
func (in *Installer) touched() (files, dirs []string) {
	files = append(files, in.unitPath(SocketUnit), in.unitPath(ServiceUnit), BinLink, in.layout().Config(), BinaryPath(in.Config, in.Release))
	if d := MasterKeyDropIn(in.Config); d != "" {
		files = append(files, d)
	}
	if d := GatewayDropIn(in.Config); d != "" {
		files = append(files, d)
		for _, u := range in.gatewayUnits() {
			files = append(files, in.unitPath(u))
		}
	}
	if u := in.controlUnitPath(); u != "" {
		files = append(files, u)
	}
	l := in.layout()
	dirs = []string{l.Root, l.Airctl(), l.Bin(), l.State(), l.Control(), l.ControlData(), l.ControlChannels(), l.Secrets(), l.Creds(), l.Archives(), l.Etc(), l.Libexec()}
	for _, k := range kinds() {
		dirs = append(dirs, l.Kind(k))
	}
	return files, dirs
}

// controlUnitPath is the control service unit file when web is enabled.
func (in *Installer) controlUnitPath() string {
	if in.Config.Web == nil {
		return ""
	}
	return in.unitPath(in.Config.Web.ControlUnit)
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

// loadConfig prefers the configuration already in the root's tree, with
// the gateway addresses the installer was given. The file names its own
// root: a configuration naming another one is refused.
func (in *Installer) loadConfig() error {
	file := in.layout().Config()
	b, _, err := in.Files.ReadFile(file, 64<<10)
	switch {
	case err == nil:
		c, err := ParseConfig(b)
		if err != nil {
			return err
		}
		if c.Root != in.Config.Root {
			return fmt.Errorf("%s: field %q is %s; the configuration lives in its own tree (%s)", file, "root", c.Root, in.Config.Root)
		}
		in.Config = c
	case !errors.Is(err, fault.NotFound) && !isNotExist(err):
		return err
	}
	if err := in.Config.SetGatewayListen(in.GatewayHTTP, in.GatewayHTTPS); err != nil {
		return err
	}
	return in.Config.Validate()
}

// Effective is the configuration Install writes: the one on the host (or
// the installer's) with the gateway addresses it was given.
func (in *Installer) Effective() (Config, error) {
	err := in.loadConfig()
	return in.Config, err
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
	if err := in.refuseOldLayout(); err != nil {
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

	// 1. snapshot everything about to change (the state directory must
	// exist to hold it)
	l := in.layout()
	for _, d := range []struct {
		p    string
		mode uint32
	}{{l.Root, layout.RootMode}, {l.Airctl(), layout.AirctlMode}, {l.State(), layout.StateMode}} {
		if ok, _ := in.Files.Exists(d.p); !ok {
			if err := in.ensureDir(d.p, d.mode, 0); err != nil {
				return nil, err
			}
		}
	}
	files, dirs := in.touched()
	m, err := in.Snapshots.Take(in.Release, in.Clock.Now(), files, dirs, in.unitStates(ctx, in.snapshotUnits()))
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	in.say("snapshot %s (%d paths)", m.ID, len(m.Entries))

	// 2. layout
	if err := in.ensureLayout(int(opsGroup.GID)); err != nil {
		return m, err
	}

	// 3. binary, link, configuration
	if err := in.ensureDir(in.layout().Bin(), layout.BinMode, 0); err != nil {
		return m, err
	}
	bin := BinaryPath(in.Config, in.Release)
	if err := in.Files.WriteFile(bin, in.Binary, layout.BinaryFileMode, 0, 0); err != nil {
		return m, err
	}
	in.say("binary %s sha256 %s", bin, sha256hex.Sum(in.Binary))
	if err := in.Files.Symlink(bin, BinLink); err != nil {
		return m, err
	}
	if err := in.ensureDir(l.Etc(), layout.EtcMode, 0); err != nil {
		return m, err
	}
	cfg, _ := json.MarshalIndent(in.Config, "", "  ")
	if err := in.Files.WriteFile(l.Config(), append(cfg, '\n'), 0o600, 0, 0); err != nil {
		return m, err
	}

	// 4. units, over D-Bus
	svc, err := RenderService(bin, l.Config())
	if err != nil {
		return m, err
	}
	if err := in.Files.WriteFile(in.unitPath(SocketUnit), []byte(RenderSocket(in.Config.Socket, socketGroup)), 0o644, 0, 0); err != nil {
		return m, err
	}
	if err := in.Files.WriteFile(in.unitPath(ServiceUnit), []byte(svc), 0o644, 0, 0); err != nil {
		return m, err
	}
	if in.Config.Web != nil {
		l := in.layout()
		u := in.Config.Web.DelegateUser
		ctlUnit, err := RenderControlService(bin, l.CTLServiceConfig(), l.ControlDB(), u, socketGroup, l.ControlData(), l.ControlChannels())
		if err != nil {
			return m, err
		}
		if err := in.Files.WriteFile(in.controlUnitPath(), []byte(ctlUnit), 0o644, 0, 0); err != nil {
			return m, err
		}
	}
	if d := MasterKeyDropIn(in.Config); d != "" {
		if err := in.ensureDir(path.Dir(d), 0o755, 0); err != nil {
			return m, err
		}
		if err := in.Files.WriteFile(d, []byte(api.MasterKeyDropIn(MasterKeyFile(in.Config), "")), 0o644, 0, 0); err != nil {
			return m, err
		}
	}
	if d := GatewayDropIn(in.Config); d != "" {
		l, unit := in.Config.Web.GatewayListen, in.Config.Web.ControlUnit
		for _, s := range []struct{ unit, name, addr string }{{GatewayHTTPSocket, "http", l.HTTP}, {GatewayHTTPSSocket, "https", l.HTTPS}} {
			if err := in.Files.WriteFile(in.unitPath(s.unit), []byte(RenderGatewaySocket(s.name, s.addr, unit)), 0o644, 0, 0); err != nil {
				return m, err
			}
		}
		if err := in.ensureDir(path.Dir(d), 0o755, 0); err != nil {
			return m, err
		}
		if err := in.Files.WriteFile(d, []byte(RenderGatewayDropIn()), 0o644, 0, 0); err != nil {
			return m, err
		}
	}
	if err := in.Units.DaemonReload(ctx); err != nil {
		return m, err
	}
	enable := append([]string{SocketUnit, ServiceUnit}, in.gatewayUnits()...)
	if in.Config.Web != nil {
		enable = append(enable, in.Config.Web.ControlUnit)
	}
	for _, u := range enable {
		if err := in.Units.Enable(ctx, u); err != nil {
			return m, err
		}
	}
	// the gateway sockets start with the CTL unit, which requires them
	if _, err := in.Units.Start(ctx, SocketUnit); err != nil {
		return m, err
	}
	if _, err := in.Units.Restart(ctx, ServiceUnit); err != nil {
		return m, fmt.Errorf("%s did not start (see journalctl -u %s): %w", ServiceUnit, ServiceUnit, err)
	}
	in.say("installed AirCreach %s; %s and %s enabled and running", in.Release, SocketUnit, ServiceUnit)
	return m, nil
}

// StartControl (re)starts the control service unit after an install, once
// what it loads exists: its configuration (Layout.CTLServiceConfig, written
// by the operator) and the master key credential the host agent seals
// after Install. Until then the unit stays enabled but stopped, and the
// operator is told what is missing. started reports whether it runs.
func (in *Installer) StartControl(ctx context.Context) (started bool, err error) {
	if in.Config.Web == nil {
		return false, nil
	}
	unit := in.Config.Web.ControlUnit
	for _, p := range []string{in.layout().CTLServiceConfig(), MasterKeyFile(in.Config)} {
		ok, err := in.Files.Exists(p)
		if err != nil {
			return false, err
		}
		if !ok {
			in.say("%s enabled, not started: %s is missing; start the unit once it exists", unit, p)
			return false, nil
		}
	}
	if _, err := in.Units.Restart(ctx, unit); err != nil {
		return false, fmt.Errorf("%s did not start (see journalctl -u %s): %w", unit, unit, err)
	}
	in.say("%s running", unit)
	return true, nil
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
	g, err := in.Directory.Group(in.Config.OpsGroup)
	return account.Group(g), err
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
		uid  int
		gid  int
	}
	steps := []step{
		{l.Root, layout.RootMode, 0, 0},
		{l.Airctl(), layout.AirctlMode, 0, 0},
		{l.Bin(), layout.BinMode, 0, 0},
		{l.Etc(), layout.EtcMode, 0, 0},
		{l.Libexec(), layout.LibexecMode, 0, 0},
		{l.State(), layout.StateMode, 0, 0},
		{l.Secrets(), layout.StateMode, 0, 0},
		{l.Creds(), layout.StateMode, 0, 0},
		{l.Control(), layout.ControlMode, 0, 0},
		{l.Archives(), layout.BackupsMode, 0, opsGID},
	}
	for _, k := range kinds() {
		steps = append(steps, step{l.Kind(k), layout.KindMode, 0, opsGID})
	}
	for _, s := range steps {
		if err := in.Files.EnsureDir(s.p, s.mode, s.uid, s.gid); err != nil {
			return err
		}
		if err := in.Files.SetOwnerMode(s.p, s.mode, s.uid, s.gid); err != nil {
			return err
		}
	}
	// control data and channels: ownership depends on the control-service account when web is enabled
	ctlUID, ctlGID := 0, 0
	if in.Config.Web != nil {
		u, err := in.Directory.User(in.Config.Web.DelegateUser)
		if err != nil {
			return fmt.Errorf("web.delegate_user %q: %w", in.Config.Web.DelegateUser, err)
		}
		ctlUID, ctlGID = int(u.UID), int(u.GID)
	}
	for _, s := range []step{
		{l.ControlData(), layout.ControlDataMode, ctlUID, ctlGID},
		{l.ControlChannels(), layout.ControlChannelsMode, 0, ctlGID},
	} {
		if err := in.Files.EnsureDir(s.p, s.mode, s.uid, s.gid); err != nil {
			return err
		}
		if err := in.Files.SetOwnerMode(s.p, s.mode, s.uid, s.gid); err != nil {
			return err
		}
	}
	return nil
}

// refuseOldLayout rejects hosts that still have the pre-.airctl layout or
// the old binary library directory. Development installs do not migrate.
func (in *Installer) refuseOldLayout() error {
	l := in.layout()
	if ok, _ := in.Files.Exists(l.LegacySystem()); ok {
		return fmt.Errorf("refusing to modify host: legacy layout %s exists; remove it and install on a clean root (no automatic migration)", l.LegacySystem())
	}
	if ok, _ := in.Files.Exists(layout.LegacyLibDir); ok {
		return fmt.Errorf("refusing to modify host: legacy binary directory %s exists; remove it before installing under .airctl/bin", layout.LegacyLibDir)
	}
	return nil
}

// Uninstall stops and removes airctl's units and command link. Data,
// configuration, installed releases and snapshots stay.
func (in *Installer) Uninstall(ctx context.Context) error {
	if err := in.loadConfig(); err != nil {
		return err
	}
	if err := in.refuseOldLayout(); err != nil {
		return err
	}
	units := append(in.gatewayUnits(), ServiceUnit, SocketUnit)
	if in.Config.Web != nil {
		units = append([]string{in.Config.Web.ControlUnit}, units...)
	}
	for _, u := range units {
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
	for _, d := range []string{MasterKeyDropIn(in.Config), GatewayDropIn(in.Config)} {
		if d == "" {
			continue
		}
		if err := in.Files.Remove(d); err != nil && !isNotExist(err) {
			return err
		}
	}
	if err := in.Units.DaemonReload(ctx); err != nil {
		return err
	}
	in.say("AirCreach units and %s removed; data in %s kept", BinLink, in.Config.Root)
	return nil
}

// Rollback restores the installation captured by snapshot id ("" = the
// newest): the previous release, or no release at all after a first
// install. Data and the database are never touched.
func (in *Installer) Rollback(ctx context.Context, id string) (*port.Manifest, error) {
	_ = in.loadConfig()
	if err := in.refuseOldLayout(); err != nil {
		return nil, err
	}
	m, err := in.Snapshots.Load(id)
	if err != nil {
		return nil, err
	}
	// the gateway sockets stop only when the snapshot has no unit file
	// for them: a running control service holds their listeners, which a
	// socket unit started again could not bind
	stop := []string{ServiceUnit, SocketUnit}
	if in.Config.Web != nil {
		stop = append([]string{in.Config.Web.ControlUnit}, stop...)
	}
	for _, u := range in.gatewayUnits() {
		if !snapshotHas(m, in.unitPath(u)) {
			stop = append([]string{u}, stop...)
		}
	}
	for _, u := range stop {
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

// snapshotHas reports whether m holds file f as a file.
func snapshotHas(m *port.Manifest, f string) bool {
	for _, e := range m.Entries {
		if e.Path == f && e.Kind == port.SnapFile {
			return true
		}
	}
	return false
}

// socketGroup is the group owning api.sock: the actual primary group of
// the control service's account (looked up by its gid) when the web section
// is present, else root (only root may connect). A missing account or
// primary group fails the install: the socket would otherwise lock the
// control service out.
func (in *Installer) socketGroup() (string, error) {
	if in.Config.Web == nil {
		return "root", nil
	}
	name := in.Config.Web.DelegateUser
	u, err := in.Directory.User(name)
	if err != nil {
		return "", fmt.Errorf("web.delegate_user %q: the control service account does not exist (create it before installing): %w", name, err)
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
