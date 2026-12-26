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
	"path"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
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

// SnapshotDir is where installation snapshots are kept.
func SnapshotDir(cfg Config) string {
	return layout.Layout{Root: cfg.Root}.InstallSnapshots()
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

	applied    Installed
	hasApplied bool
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
	return path.Join(cfg.UnitDir, cfg.Units.Control+".d", "airctl-master-key.conf")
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
	return path.Join(cfg.UnitDir, cfg.Units.Control+".d", "airctl-gateway.conf")
}

// snapshotUnits are the units whose state a snapshot records and a
// rollback restores: the applied names and the desired names, in start
// order (the host agent's, the gateway sockets, then the control service).
func (in *Installer) snapshotUnits() []string {
	var units []string
	if in.hasApplied {
		units = addUnique(units, in.applied.OwnUnits()...)
	}
	units = addUnique(units, in.Config.Units.AgentSocket, in.Config.Units.Agent)
	units = addUnique(units, in.gatewayUnits()...)
	if in.Config.Web != nil {
		units = addUnique(units, in.Config.Units.Control)
	}
	return units
}

func addUnique(dst []string, items ...string) []string {
	for _, x := range items {
		if x == "" || slices.Contains(dst, x) {
			continue
		}
		dst = append(dst, x)
	}
	return dst
}

func controlDropInDir(unitDir, control string) string {
	if control == "" {
		return ""
	}
	return path.Join(unitDir, control+".d")
}

// gatewayUnits are the gateway socket units (none without
// web.gateway_listen).
func (in *Installer) gatewayUnits() []string {
	if GatewayDropIn(in.Config) == "" {
		return nil
	}
	return []string{in.Config.Units.GatewayHTTP, in.Config.Units.GatewayHTTPS}
}

// touched lists every file the install may replace or create: the
// applied paths, the desired paths, and installed.json.
func (in *Installer) touched() (files, dirs []string) {
	files = addUnique(files, in.layout().Installed(), BinLink, in.layout().Config(), BinaryPath(in.Config, in.Release))
	if in.hasApplied {
		for _, u := range in.applied.OwnUnits() {
			files = addUnique(files, in.unitPath(u))
		}
		files = addUnique(files, in.applied.MasterKeyDropIn(in.Config.UnitDir), in.applied.GatewayDropIn(in.Config.UnitDir))
	}
	files = addUnique(files, in.unitPath(in.Config.Units.AgentSocket), in.unitPath(in.Config.Units.Agent))
	if d := MasterKeyDropIn(in.Config); d != "" {
		files = addUnique(files, d)
	}
	if d := GatewayDropIn(in.Config); d != "" {
		files = addUnique(files, d)
		for _, u := range in.gatewayUnits() {
			files = addUnique(files, in.unitPath(u))
		}
	}
	if u := in.controlUnitPath(); u != "" {
		files = addUnique(files, u)
	}
	l := in.layout()
	dirs = []string{l.Root}
	for _, d := range l.Tree() {
		dirs = append(dirs, d.Path)
	}
	dirs = append(dirs, l.Home(layout.BuiltinRoot))
	if in.hasApplied && in.applied.Control {
		dirs = addUnique(dirs, controlDropInDir(in.Config.UnitDir, in.applied.Units.Control))
	}
	if in.Config.Web != nil {
		dirs = addUnique(dirs, controlDropInDir(in.Config.UnitDir, in.Config.Units.Control))
	}
	return files, dirs
}

// controlUnitPath is the control service unit file when web is enabled.
func (in *Installer) controlUnitPath() string {
	if in.Config.Web == nil {
		return ""
	}
	return in.unitPath(in.Config.Units.Control)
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
	default:
		if err := in.Config.completeUnits(); err != nil {
			return err
		}
	}
	if err := in.Config.SetGatewayListen(in.GatewayHTTP, in.GatewayHTTPS); err != nil {
		return err
	}
	return in.Config.Validate()
}

// loadInstalled reads the applied record. A missing file is an empty
// applied set.
func (in *Installer) loadInstalled() error {
	inst, ok, err := LoadInstalled(in.Files, in.layout().Installed())
	if err != nil {
		return err
	}
	in.applied, in.hasApplied = inst, ok
	return nil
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
	if err := in.loadInstalled(); err != nil {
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

	// 1. snapshot everything about to change (the snapshot directory
	// must exist to hold it)
	l := in.layout()
	for _, d := range []struct {
		p    string
		mode uint32
	}{{l.Root, layout.RootMode}, {l.Airctl(), layout.AirctlMode}, {l.Backups(), layout.TraverseMode}, {l.InstallSnapshots(), layout.PrivateDirMode}} {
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

	// 4. retire applied units this install no longer wants, then write
	// the desired units. An old socket that shares ListenStream with the
	// new one must stop before the new unit is written.
	if err := in.retire(ctx); err != nil {
		return m, err
	}

	// 5. units, over D-Bus
	svc, err := RenderService(bin, l.Config(), in.Config.Units.AgentSocket)
	if err != nil {
		return m, err
	}
	if err := in.Files.WriteFile(in.unitPath(in.Config.Units.AgentSocket), []byte(RenderSocket(in.Config.Socket, socketGroup, in.Config.Units.Agent)), 0o644, 0, 0); err != nil {
		return m, err
	}
	if err := in.Files.WriteFile(in.unitPath(in.Config.Units.Agent), []byte(svc), 0o644, 0, 0); err != nil {
		return m, err
	}
	if in.Config.Web != nil {
		l := in.layout()
		u := in.Config.Web.DelegateUser
		ctlUnit, err := RenderControlService(bin, l.CTLServiceConfig(), l.ControlDB(), u, socketGroup, l.ControlData(), in.Config.Units.AgentSocket)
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
		l, unit := in.Config.Web.GatewayListen, in.Config.Units.Control
		for _, s := range []struct{ unit, name, addr string }{{in.Config.Units.GatewayHTTP, "http", l.HTTP}, {in.Config.Units.GatewayHTTPS, "https", l.HTTPS}} {
			if err := in.Files.WriteFile(in.unitPath(s.unit), []byte(RenderGatewaySocket(s.name, s.addr, unit)), 0o644, 0, 0); err != nil {
				return m, err
			}
		}
		if err := in.ensureDir(path.Dir(d), 0o755, 0); err != nil {
			return m, err
		}
		if err := in.Files.WriteFile(d, []byte(RenderGatewayDropIn(in.Config.Units.GatewayHTTP, in.Config.Units.GatewayHTTPS)), 0o644, 0, 0); err != nil {
			return m, err
		}
	}
	if err := in.Units.DaemonReload(ctx); err != nil {
		return m, err
	}
	enable := append([]string{in.Config.Units.AgentSocket, in.Config.Units.Agent}, in.gatewayUnits()...)
	if in.Config.Web != nil {
		enable = append(enable, in.Config.Units.Control)
	}
	for _, u := range enable {
		if err := in.Units.Enable(ctx, u); err != nil {
			return m, err
		}
	}
	// the gateway sockets start with the CTL unit, which requires them
	if _, err := in.Units.Start(ctx, in.Config.Units.AgentSocket); err != nil {
		return m, err
	}
	if _, err := in.Units.Restart(ctx, in.Config.Units.Agent); err != nil {
		return m, fmt.Errorf("%s did not start (see journalctl -u %s): %w", in.Config.Units.Agent, in.Config.Units.Agent, err)
	}
	if err := SaveInstalled(in.Files, in.layout().Installed(), DesiredInstalled(in.Config)); err != nil {
		return m, err
	}
	in.say("installed AirCreach %s; %s and %s enabled and running", in.Release, in.Config.Units.AgentSocket, in.Config.Units.Agent)
	return m, nil
}

// retire stops, disables and removes applied own units that the desired
// set no longer names, and the drop-ins of a control unit that is going
// away or changing name. Start order reversed: control, gateway sockets,
// agent service, agent socket.
func (in *Installer) retire(ctx context.Context) error {
	if !in.hasApplied {
		return nil
	}
	desired := DesiredInstalled(in.Config)
	want := map[string]bool{}
	for _, u := range desired.OwnUnits() {
		want[u] = true
	}
	applied := in.applied
	socketChanging := applied.Units.AgentSocket != "" && !want[applied.Units.AgentSocket]
	gatewayChanging := false
	if applied.Gateway {
		for _, u := range []string{applied.Units.GatewayHTTP, applied.Units.GatewayHTTPS} {
			if !want[u] {
				gatewayChanging = true
			}
		}
	}
	stopAgent := applied.Units.Agent != "" && (!want[applied.Units.Agent] || socketChanging)
	if applied.Control && (!want[applied.Units.Control] || socketChanging || gatewayChanging) {
		if err := in.stopLoaded(ctx, applied.Units.Control); err != nil {
			return err
		}
	}
	if applied.Gateway {
		for _, u := range []string{applied.Units.GatewayHTTPS, applied.Units.GatewayHTTP} {
			if !want[u] {
				if err := in.stopLoaded(ctx, u); err != nil {
					return err
				}
			}
		}
	}
	if stopAgent {
		if err := in.stopLoaded(ctx, applied.Units.Agent); err != nil {
			return err
		}
	}
	if applied.Units.AgentSocket != "" && !want[applied.Units.AgentSocket] {
		if err := in.stopLoaded(ctx, applied.Units.AgentSocket); err != nil {
			return err
		}
	}
	for _, u := range applied.OwnUnits() {
		if want[u] {
			continue
		}
		if st, err := in.Units.Status(ctx, u); err == nil && st.LoadState != "not-found" {
			if err := in.Units.Disable(ctx, u); err != nil {
				return err
			}
		}
		if err := in.Files.Remove(in.unitPath(u)); err != nil && !isNotExist(err) {
			return err
		}
	}
	if applied.Control {
		switch {
		case !desired.Control || applied.Units.Control != desired.Units.Control:
			if err := in.Files.RemoveTree(controlDropInDir(in.Config.UnitDir, applied.Units.Control)); err != nil && !isNotExist(err) {
				return err
			}
		case applied.Gateway && !desired.Gateway:
			if d := applied.GatewayDropIn(in.Config.UnitDir); d != "" {
				if err := in.Files.Remove(d); err != nil && !isNotExist(err) {
					return err
				}
			}
		}
	}
	return nil
}

// stopLoaded stops u when systemd still has it.
func (in *Installer) stopLoaded(ctx context.Context, u string) error {
	if u == "" {
		return nil
	}
	st, err := in.Units.Status(ctx, u)
	if err != nil || st.LoadState == "not-found" {
		return nil
	}
	if st.ActiveState == "inactive" {
		return nil
	}
	_, err = in.Units.Stop(ctx, u)
	return err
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
	unit := in.Config.Units.Control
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

// ensureLayout makes the root, the kind directories and AirCreach's own
// tree (layout.Tree) at their owners and modes: the control service's
// directories belong to its account when the web section is present, to
// root otherwise.
func (in *Installer) ensureLayout(opsGID int) error {
	l := in.layout()
	ctlUID, ctlGID := 0, 0
	if in.Config.Web != nil {
		u, err := in.Directory.User(in.Config.Web.DelegateUser)
		if err != nil {
			return fmt.Errorf("web.delegate_user %q: %w", in.Config.Web.DelegateUser, err)
		}
		ctlUID, ctlGID = int(u.UID), int(u.GID)
	}
	uid := map[layout.Principal]int{layout.Root: 0, layout.Control: ctlUID, layout.Ops: 0}
	gid := map[layout.Principal]int{layout.Root: 0, layout.Control: ctlGID, layout.Ops: opsGID}
	type step struct {
		p    string
		mode uint32
		uid  int
		gid  int
	}
	steps := []step{{l.Root, layout.RootMode, 0, 0}}
	for _, d := range l.Tree() {
		steps = append(steps, step{d.Path, d.Mode, uid[d.Owner], gid[d.Group]})
	}
	// the builtin service root only: every other root is the operator's,
	// made by the first service created in it
	steps = append(steps, step{l.Home(layout.BuiltinRoot), layout.HomeMode, 0, opsGID})
	for _, s := range steps {
		if err := in.Files.EnsureDir(s.p, s.mode, s.uid, s.gid); err != nil {
			return err
		}
		if err := in.Files.SetOwnerMode(s.p, s.mode, s.uid, s.gid); err != nil {
			return err
		}
	}
	return nil
}

// Uninstall stops and removes airctl's units and command link. Data,
// configuration, installed releases and snapshots stay.
func (in *Installer) Uninstall(ctx context.Context) error {
	if err := in.loadConfig(); err != nil {
		return err
	}
	if err := in.loadInstalled(); err != nil {
		return err
	}
	units := in.appliedOwnUnits()
	if !in.hasApplied {
		units = append(in.gatewayUnits(), in.Config.Units.Agent, in.Config.Units.AgentSocket)
		if in.Config.Web != nil {
			units = append([]string{in.Config.Units.Control}, units...)
		}
	} else {
		units = reverse(units)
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
	dropIns := []string{MasterKeyDropIn(in.Config), GatewayDropIn(in.Config)}
	if in.hasApplied {
		dropIns = []string{in.applied.MasterKeyDropIn(in.Config.UnitDir), in.applied.GatewayDropIn(in.Config.UnitDir)}
	}
	for _, d := range dropIns {
		if d == "" {
			continue
		}
		if err := in.Files.Remove(d); err != nil && !isNotExist(err) {
			return err
		}
	}
	if err := in.Files.Remove(in.layout().Installed()); err != nil && !isNotExist(err) {
		return err
	}
	if err := in.Units.DaemonReload(ctx); err != nil {
		return err
	}
	in.say("AirCreach units and %s removed; data in %s kept", BinLink, in.Config.Root)
	return nil
}

func (in *Installer) appliedOwnUnits() []string {
	if !in.hasApplied {
		return nil
	}
	return in.applied.OwnUnits()
}

func reverse(xs []string) []string {
	out := slices.Clone(xs)
	slices.Reverse(out)
	return out
}

// Rollback restores the installation captured by snapshot id ("" = the
// newest): the previous release, or no release at all after a first
// install. Data and the database are never touched.
func (in *Installer) Rollback(ctx context.Context, id string) (*port.Manifest, error) {
	if err := in.loadConfig(); err != nil {
		return nil, err
	}
	if err := in.loadInstalled(); err != nil {
		return nil, err
	}
	m, err := in.Snapshots.Load(id)
	if err != nil {
		return nil, err
	}
	// the gateway sockets stop only when the snapshot has no unit file
	// for them: a running control service holds their listeners, which a
	// socket unit started again could not bind
	var disableErrs []error
	for _, u := range in.rollbackStop(m) {
		st, stErr := in.Units.Status(ctx, u)
		if stErr != nil {
			if fault.KindOf(stErr) == fault.NotFound || st.LoadState == "not-found" {
				continue
			}
			disableErrs = append(disableErrs, fmt.Errorf("status %s: %w", u, stErr))
			if _, err := in.Units.Stop(ctx, u); err != nil {
				return m, errors.Join(append(disableErrs, err)...)
			}
			if err := in.Units.Disable(ctx, u); err != nil {
				disableErrs = append(disableErrs, fmt.Errorf("disable %s: %w", u, err))
			}
			continue
		}
		if st.LoadState != "not-found" && st.ActiveState != "inactive" {
			if _, err := in.Units.Stop(ctx, u); err != nil {
				return m, errors.Join(append(disableErrs, err)...)
			}
		}
		if st.LoadState != "not-found" {
			if err := in.Units.Disable(ctx, u); err != nil {
				disableErrs = append(disableErrs, fmt.Errorf("disable %s: %w", u, err))
			}
		}
	}
	// directories first (owners/modes), then files and links
	for _, dirs := range []bool{true, false} {
		for _, e := range m.Entries {
			if (e.Kind == port.SnapDir) != dirs {
				continue
			}
			if err := in.Snapshots.Restore(m, e); err != nil {
				return m, errors.Join(append(disableErrs, fmt.Errorf("restore %s: %w", e.Path, err))...)
			}
		}
	}
	if err := in.Units.DaemonReload(ctx); err != nil {
		return m, errors.Join(append(disableErrs, err)...)
	}
	for _, u := range m.Units {
		if u.Enabled {
			if err := in.Units.Enable(ctx, u.Unit); err != nil {
				return m, errors.Join(append(disableErrs, err)...)
			}
		}
		if u.Active {
			if _, err := in.Units.Start(ctx, u.Unit); err != nil {
				return m, errors.Join(append(disableErrs, err)...)
			}
		}
	}
	if err := in.Snapshots.Retire(m.ID); err != nil {
		return m, errors.Join(append(disableErrs, err)...)
	}
	if len(disableErrs) > 0 {
		return m, errors.Join(disableErrs...)
	}
	in.say("rolled back to the installation before %s", m.ID)
	return m, nil
}

// rollbackStop is the union of applied, desired and snapshot units, in
// stop order: control, gateway sockets the snapshot does not hold, the
// host agent service, then sockets.
func (in *Installer) rollbackStop(m *port.Manifest) []string {
	agent, sockets, control, gateway := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	mark := func(dst map[string]bool, names ...string) {
		for _, n := range names {
			if n != "" {
				dst[n] = true
			}
		}
	}
	if in.hasApplied {
		mark(agent, in.applied.Units.Agent)
		mark(sockets, in.applied.Units.AgentSocket)
		if in.applied.Control {
			mark(control, in.applied.Units.Control)
		}
		if in.applied.Gateway {
			mark(gateway, in.applied.Units.GatewayHTTP, in.applied.Units.GatewayHTTPS)
		}
	}
	mark(agent, in.Config.Units.Agent)
	mark(sockets, in.Config.Units.AgentSocket)
	if in.Config.Web != nil {
		mark(control, in.Config.Units.Control)
	}
	for _, u := range in.gatewayUnits() {
		mark(gateway, u)
	}
	var all []string
	if in.hasApplied {
		all = addUnique(all, in.applied.OwnUnits()...)
	}
	all = addUnique(all, in.snapshotDesired()...)
	for _, u := range m.Units {
		all = addUnique(all, u.Unit)
	}
	var stopControl, stopGateway, stopAgent, stopSocket []string
	for _, u := range all {
		switch {
		case control[u]:
			stopControl = addUnique(stopControl, u)
		case gateway[u]:
			if !snapshotHas(m, in.unitPath(u)) {
				stopGateway = addUnique(stopGateway, u)
			}
		case agent[u]:
			stopAgent = addUnique(stopAgent, u)
		case sockets[u]:
			stopSocket = addUnique(stopSocket, u)
		case strings.HasSuffix(u, ".service"):
			stopControl = addUnique(stopControl, u)
		case strings.HasSuffix(u, ".socket"):
			if !snapshotHas(m, in.unitPath(u)) {
				stopGateway = addUnique(stopGateway, u)
			}
		}
	}
	stop := append(stopControl, stopGateway...)
	stop = append(stop, stopAgent...)
	return append(stop, stopSocket...)
}

func (in *Installer) snapshotDesired() []string {
	units := []string{in.Config.Units.AgentSocket, in.Config.Units.Agent}
	units = append(units, in.gatewayUnits()...)
	if in.Config.Web != nil {
		units = append(units, in.Config.Units.Control)
	}
	return units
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
