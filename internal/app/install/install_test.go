package install

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

type snaps struct {
	taken    []string
	restored []string
	m        *port.Manifest
}

// configFile and ctlConfigFile are the configuration files of the
// default root the tests install into.
var (
	configFile    = layout.Layout{Root: layout.DefaultRoot}.Config()
	ctlConfigFile = layout.Layout{Root: layout.DefaultRoot}.CTLServiceConfig()
)

func (s *snaps) Take(v string, now time.Time, files, dirs []string, units []port.UnitState) (*port.Manifest, error) {
	s.taken = append(append(s.taken, files...), dirs...)
	s.m = &port.Manifest{ID: "s1", Version: v, CreatedAt: now, Units: units}
	for _, p := range append(files, dirs...) {
		s.m.Entries = append(s.m.Entries, port.SnapshotEntry{Path: p, Kind: port.SnapAbsent})
	}
	return s.m, nil
}
func (s *snaps) Load(string) (*port.Manifest, error) { return s.m, nil }
func (s *snaps) Restore(_ *port.Manifest, e port.SnapshotEntry) error {
	s.restored = append(s.restored, e.Path)
	return nil
}
func (s *snaps) Retire(string) error     { return nil }
func (s *snaps) List() ([]string, error) { return []string{"s1"}, nil }

func TestInstallLayoutAndRollback(t *testing.T) {
	cfg := DefaultConfig()
	unitDir := cfg.UnitDir
	fs := hostfake.NewFiles(path.Dir(cfg.Root), unitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	units := hostfake.NewUnits(hostfake.NewUnitFiles(fs, unitDir))
	sn := &snaps{}
	var out bytes.Buffer
	acc := hostfake.NewAccounts(fs)
	in := &Installer{Units: units, Directory: acc, Users: acc, Groups: acc, Files: fs, Snapshots: sn, Config: cfg,
		Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{}}
	ctx := context.Background()
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	l := layout.Layout{Root: cfg.Root}
	ops, err := acc.Group(cfg.OpsGroup)
	if err != nil {
		t.Fatal(err)
	}
	// the whole own tree at its modes (no web section: the control
	// service's directories stay root's); nothing beside .airctl but the kinds
	for _, d := range l.Tree() {
		gid := uint32(0)
		if d.Group == layout.Ops {
			gid = ops.GID
		}
		if st, err := fs.Stat(d.Path); err != nil || !st.IsDir || st.Mode != d.Mode || st.UID != 0 || st.GID != gid {
			t.Fatalf("%s: %+v %v, want mode %o gid %d", d.Path, st, err, d.Mode, gid)
		}
	}
	if ok, _ := fs.Exists(path.Join(cfg.Root, "backups")); ok {
		t.Fatal("<root>/backups made: backups live in .airctl/backups")
	}
	if b, _, err := fs.ReadFile(BinaryPath(cfg, "1.2.3"), 1<<10); err != nil || string(b) != "ELF" {
		t.Fatalf("binary: %q %v", b, err)
	}
	if b, _, _ := fs.ReadFile(BinLink, 1<<10); string(b) != "symlink:"+BinaryPath(cfg, "1.2.3") {
		t.Fatalf("link: %q", b)
	}
	if !contains(sn.taken, l.Secrets()) || !contains(sn.taken, l.ControlData()) || !contains(sn.taken, BinLink) {
		t.Fatalf("snapshot misses paths: %v", sn.taken)
	}
	// self-contained: the configuration in the tree's etc, nothing in /etc/airctl
	if _, info, err := fs.ReadFile(l.Config(), 1<<16); err != nil || info.Mode != 0o600 || info.UID != 0 {
		t.Fatalf("config %s: %+v %v", l.Config(), info, err)
	}
	for d, mode := range map[string]uint32{l.Etc(): layout.EtcMode, l.Programs(): layout.ProgramsMode} {
		if st, err := fs.Stat(d); err != nil || !st.IsDir || st.Mode != mode || st.UID != 0 {
			t.Fatalf("%s: %+v %v", d, st, err)
		}
	}
	if ok, _ := fs.Exists("/etc/airctl"); ok {
		t.Fatal("/etc/airctl written")
	}
	if u, _, _ := fs.ReadFile(path.Join(unitDir, DefaultAgentUnit), 1<<16); !strings.Contains(string(u), " daemon --config "+l.Config()) || !strings.Contains(string(u), "Requires="+DefaultAgentSocket+"\n") {
		t.Fatalf("unit: %s", u)
	}
	if sock, _, _ := fs.ReadFile(path.Join(unitDir, DefaultAgentSocket), 1<<12); !strings.Contains(string(sock), "Service="+DefaultAgentUnit+"\n") {
		t.Fatalf("socket unit: %s", sock)
	}
	if ok, _ := fs.Exists(path.Join(unitDir, DefaultControlUnit)); ok {
		t.Fatal("control unit written without a web section")
	}
	b, _, err := fs.ReadFile(l.Config(), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	written, err := ParseConfig(b)
	if err != nil || written.Units != cfg.Units {
		t.Fatalf("written units: %+v %v", written.Units, err)
	}
	if _, info, err := fs.ReadFile(l.Installed(), 1<<16); err != nil || info.Mode != 0o600 || info.UID != 0 {
		t.Fatalf("installed %s: %+v %v", l.Installed(), info, err)
	}
	if !contains(sn.taken, l.Installed()) {
		t.Fatalf("snapshot misses installed.json: %v", sn.taken)
	}
	if _, err := in.Rollback(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if len(sn.restored) != len(sn.m.Entries) {
		t.Fatalf("restored %d of %d", len(sn.restored), len(sn.m.Entries))
	}
}

func TestInstallRejectsBadRelease(t *testing.T) {
	in := &Installer{Release: "1.0 ; x", Binary: []byte("x")}
	if _, err := in.Install(context.Background()); err == nil {
		t.Fatal("unsafe release accepted")
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// api.sock belongs to the CTL account's actual primary group (looked up
// by gid, not assumed from the account name); no account, no install.
func TestInstallSocketGroup(t *testing.T) {
	setup := func(t *testing.T) (*Installer, *hostfake.Accounts, *hostfake.Files) {
		cfg := DefaultConfig()
		cfg.Web = &WebConfig{DelegateUser: "airctl-ctl", Channel: ChannelConfig{Mode: ChannelUnix}}
		fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
		acc := hostfake.NewAccounts(fs)
		var out bytes.Buffer
		return &Installer{Units: hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir)), Directory: acc, Users: acc, Groups: acc, Files: fs,
			Snapshots: &snaps{}, Config: cfg, Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{}}, acc, fs
	}
	t.Run("actual primary group", func(t *testing.T) {
		in, acc, fs := setup(t)
		acc.Groups_["ctlsvc"] = &spi.Group{Name: "ctlsvc", GID: 1500}
		acc.Users_["airctl-ctl"] = spi.User{Name: "airctl-ctl", UID: 1500, GID: 1500}
		if _, err := in.Install(context.Background()); err != nil {
			t.Fatal(err)
		}
		b, _, err := fs.ReadFile(path.Join(in.Config.UnitDir, DefaultAgentSocket), 1<<12)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"SocketGroup=ctlsvc\n", "SocketMode=0660\n"} {
			if !strings.Contains(string(b), want) {
				t.Errorf("socket unit misses %q:\n%s", want, b)
			}
		}
	})
	t.Run("no account", func(t *testing.T) {
		in, _, _ := setup(t)
		_, err := in.Install(context.Background())
		if err == nil || !strings.Contains(err.Error(), "control service account does not exist") {
			t.Fatalf("install without the CTL account: %v", err)
		}
	})
	t.Run("no primary group", func(t *testing.T) {
		in, acc, _ := setup(t)
		acc.Users_["airctl-ctl"] = spi.User{Name: "airctl-ctl", UID: 1500, GID: 4242}
		if _, err := in.Install(context.Background()); err == nil || !strings.Contains(err.Error(), "gid 4242") {
			t.Fatalf("install with a dangling primary gid: %v", err)
		}
	})
	t.Run("no web section", func(t *testing.T) {
		in, _, fs := setup(t)
		in.Config.Web = nil
		if _, err := in.Install(context.Background()); err != nil {
			t.Fatal(err)
		}
		b, _, _ := fs.ReadFile(path.Join(in.Config.UnitDir, DefaultAgentSocket), 1<<12)
		if !strings.Contains(string(b), "SocketGroup=root\n") {
			t.Errorf("socket unit without web:\n%s", b)
		}
	})
}

// web.gateway_listen: install writes a socket unit per address, handing
// it to the CTL unit under its name, and the CTL unit's drop-in that
// requires and receives both and ends the gateway child with it; the
// sockets are enabled, started by the CTL unit; uninstall removes them.
func TestInstallGatewaySockets(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Web = &WebConfig{DelegateUser: "airctl-ctl", Channel: ChannelConfig{Mode: ChannelUnix},
		GatewayListen: &GatewayListen{HTTP: "0.0.0.0:80", HTTPS: "[::]:443"}}
	cfg.Units.Control = "airctl-ctl.service"
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	acc := hostfake.NewAccounts(fs)
	acc.Groups_["airctl-ctl"] = &spi.Group{Name: "airctl-ctl", GID: 1500}
	acc.Users_["airctl-ctl"] = spi.User{Name: "airctl-ctl", UID: 1500, GID: 1500}
	units := hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir))
	sn := &snaps{}
	var out bytes.Buffer
	in := &Installer{Units: units, Directory: acc, Users: acc, Groups: acc, Files: fs, Snapshots: sn, Config: cfg,
		Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{}}
	ctx := context.Background()
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	read := func(p string) string {
		b, _, err := fs.ReadFile(p, 1<<12)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for unit, want := range map[string][]string{
		DefaultGatewayHTTPSocket:  {"ListenStream=0.0.0.0:80\n", "FileDescriptorName=http\n", "Service=airctl-ctl.service\n", "Accept=no\n"},
		DefaultGatewayHTTPSSocket: {"ListenStream=[::]:443\n", "FileDescriptorName=https\n", "Service=airctl-ctl.service\n"},
	} {
		text := read(path.Join(cfg.UnitDir, unit))
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("%s misses %q:\n%s", unit, w, text)
			}
		}
	}
	drop := read(GatewayDropIn(cfg))
	for _, w := range []string{"Wants=airctl-http.socket airctl-https.socket\n", "After=airctl-http.socket airctl-https.socket\n",
		"Sockets=airctl-http.socket airctl-https.socket\n", "KillMode=control-group\n"} {
		if !strings.Contains(drop, w) {
			t.Errorf("drop-in misses %q:\n%s", w, drop)
		}
	}
	if GatewayDropIn(cfg) != path.Join(cfg.UnitDir, "airctl-ctl.service.d", "airctl-gateway.conf") {
		t.Fatalf("drop-in path %s", GatewayDropIn(cfg))
	}
	for _, p := range []string{GatewayDropIn(cfg), path.Join(cfg.UnitDir, DefaultGatewayHTTPSocket), path.Join(cfg.UnitDir, DefaultGatewayHTTPSSocket)} {
		if !contains(sn.taken, p) {
			t.Errorf("snapshot misses %s", p)
		}
	}
	calls := strings.Join(units.CallLog(), "\n")
	if !strings.Contains(calls, "enable "+DefaultGatewayHTTPSocket) || !strings.Contains(calls, "enable "+DefaultGatewayHTTPSSocket) || strings.Contains(calls, "start "+DefaultGatewayHTTPSocket) {
		t.Fatalf("calls:\n%s", calls)
	}
	// a rollback to a snapshot that has the socket units leaves them
	// running (the control service holds their listeners); one without them
	// stops them
	for _, has := range []bool{true, false} {
		for _, u := range []string{DefaultGatewayHTTPSocket, DefaultGatewayHTTPSSocket} {
			if _, err := units.Start(ctx, u); err != nil {
				t.Fatal(err)
			}
			for i, e := range sn.m.Entries {
				if e.Path == path.Join(cfg.UnitDir, u) {
					sn.m.Entries[i].Kind = map[bool]string{true: port.SnapFile, false: port.SnapAbsent}[has]
				}
			}
		}
		before := len(units.CallLog())
		if _, err := in.Rollback(ctx, "s1"); err != nil {
			t.Fatal(err)
		}
		calls := strings.Join(units.CallLog()[before:], "\n")
		if stopped := strings.Contains(calls, "stop "+DefaultGatewayHTTPSocket) && strings.Contains(calls, "stop "+DefaultGatewayHTTPSSocket); stopped == has {
			t.Fatalf("snapshot has the socket units %v, calls:\n%s", has, calls)
		}
	}
	if err := in.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{GatewayDropIn(cfg), path.Join(cfg.UnitDir, DefaultGatewayHTTPSocket)} {
		if ok, _ := fs.Exists(p); ok {
			t.Errorf("%s left after uninstall", p)
		}
	}
	// no gateway_listen: none of it
	cfg.Web.GatewayListen = nil
	if GatewayDropIn(cfg) != "" {
		t.Fatal("a gateway drop-in without gateway_listen")
	}
}

// The control service unit owns its runtime directory (ctl.sock, gateway
// generations, placed certificates) under ProtectSystem=strict and reports
// readiness (Type=notify). Install
// enables it but does not start it; StartControl starts it only once its
// configuration and the sealed master key exist.
func TestControlServiceStartsOnceConfiguredAndKeyed(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Web = &WebConfig{DelegateUser: "airctl-ctl", Channel: ChannelConfig{Mode: ChannelUnix}}
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	acc := hostfake.NewAccounts(fs)
	acc.Groups_["airctl-ctl"] = &spi.Group{Name: "airctl-ctl", GID: 1500}
	acc.Users_["airctl-ctl"] = spi.User{Name: "airctl-ctl", UID: 1500, GID: 1500}
	units := hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir))
	var out bytes.Buffer
	in := &Installer{Units: units, Directory: acc, Users: acc, Groups: acc, Files: fs, Snapshots: &snaps{}, Config: cfg,
		Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{}}
	ctx := context.Background()
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	unit, _, err := fs.ReadFile(path.Join(cfg.UnitDir, DefaultControlUnit), 1<<12)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"Type=notify\n", "Requires=airctld.socket\n", "RuntimeDirectory=airctl-ctl\n", "ProtectSystem=strict\n"} {
		if !strings.Contains(string(unit), w) {
			t.Errorf("control unit misses %q:\n%s", w, unit)
		}
	}
	restarted := func() bool { return contains(units.CallLog(), "restart "+DefaultControlUnit) }
	if restarted() {
		t.Fatal("install started the control service before its configuration and master key exist")
	}
	if started, err := in.StartControl(ctx); err != nil || started || restarted() {
		t.Fatalf("started without configuration: %v", err)
	}
	if err := fs.WriteFile(ctlConfigFile, []byte("{}"), 0o640, 0, 1500); err != nil {
		t.Fatal(err)
	}
	if started, err := in.StartControl(ctx); err != nil || started || restarted() {
		t.Fatalf("started without the master key: %v", err)
	}
	if err := fs.EnsureDir(path.Dir(MasterKeyFile(cfg)), 0o700, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := fs.WriteFile(MasterKeyFile(cfg), []byte("sealed"), 0o600, 0, 0); err != nil {
		t.Fatal(err)
	}
	if started, err := in.StartControl(ctx); err != nil || !started || !restarted() {
		t.Fatalf("configured and keyed, not started: %v %v", err, units.CallLog())
	}
	// an upgrade's snapshot records the running control service; rolling
	// back stops it before the host agent and starts it again last
	in.Release = "1.2.4"
	if _, err := in.Install(ctx); err != nil {
		t.Fatal(err)
	}
	units.Calls = nil
	if _, err := in.Rollback(ctx, ""); err != nil {
		t.Fatal(err)
	}
	calls := units.CallLog()
	stopCtl, stopAgent := slices.Index(calls, "stop "+DefaultControlUnit), slices.Index(calls, "stop "+DefaultAgentUnit)
	startAgent, startCtl := slices.Index(calls, "start "+DefaultAgentUnit), slices.Index(calls, "start "+DefaultControlUnit)
	if stopCtl < 0 || stopAgent < stopCtl || startCtl < 0 || startCtl < startAgent {
		t.Fatalf("rollback calls %v", calls)
	}
}

// The installer's gateway addresses (admin install --gateway-http/
// --gateway-https) go into the configuration it writes and the socket
// units it renders; ":320" binds every address (ListenStream=320).
func TestInstallGatewayListenFromInstaller(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Web = &WebConfig{DelegateUser: "airctl-ctl", Channel: ChannelConfig{Mode: ChannelUnix}}
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	acc := hostfake.NewAccounts(fs)
	acc.Groups_["airctl-ctl"] = &spi.Group{Name: "airctl-ctl", GID: 1500}
	acc.Users_["airctl-ctl"] = spi.User{Name: "airctl-ctl", UID: 1500, GID: 1500}
	units := hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir))
	var out bytes.Buffer
	in := &Installer{Units: units, Directory: acc, Users: acc, Groups: acc, Files: fs, Snapshots: &snaps{}, Config: cfg,
		Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{},
		GatewayHTTP: ":8080", GatewayHTTPS: ":320"}
	eff, err := in.Effective()
	if err != nil || eff.Web.GatewayListen == nil || eff.Web.GatewayListen.HTTPS != ":320" {
		t.Fatalf("effective: %+v %v", eff.Web, err)
	}
	if _, err := in.Install(context.Background()); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	b, _, err := fs.ReadFile(configFile, 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	written, err := ParseConfig(b)
	if err != nil || *written.Web.GatewayListen != (GatewayListen{HTTP: ":8080", HTTPS: ":320"}) {
		t.Fatalf("written: %+v %v", written.Web, err)
	}
	unit, _, err := fs.ReadFile(path.Join(cfg.UnitDir, DefaultGatewayHTTPSSocket), 1<<12)
	if err != nil || !strings.Contains(string(unit), "ListenStream=320\n") {
		t.Fatalf("https socket: %v\n%s", err, unit)
	}
	// a later install without addresses keeps the written ones
	in.GatewayHTTP, in.GatewayHTTPS = "", ""
	if eff, err := in.Effective(); err != nil || eff.Web.GatewayListen.HTTPS != ":320" {
		t.Fatalf("kept: %+v %v", eff.Web, err)
	}
}

// A configuration names its own tree: one in <root>/.airctl/etc naming
// another root is refused before anything changes.
func TestInstallRefusesForeignRoot(t *testing.T) {
	cfg := DefaultConfig()
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	l := layout.Layout{Root: cfg.Root}
	for _, d := range []string{l.Root, l.Airctl(), l.Etc()} {
		if err := fs.EnsureDir(d, 0o755, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := fs.WriteFile(l.Config(), []byte(strings.Replace(validConfig, `"root":"/aircreach"`, `"root":"/srv/other"`, 1)), 0o600, 0, 0); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	acc := hostfake.NewAccounts(fs)
	in := &Installer{Units: hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir)), Directory: acc, Users: acc, Groups: acc, Files: fs,
		Snapshots: &snaps{}, Config: cfg, Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{}}
	if _, err := in.Install(context.Background()); err == nil || !strings.Contains(err.Error(), "own tree") {
		t.Fatalf("foreign root: %v", err)
	}
	if ok, _ := fs.Exists(BinaryPath(cfg, "1.2.3")); ok {
		t.Fatal("binary written")
	}
}

// Custom units.agent without units.agent_socket derives the socket noun;
// install, rollback and uninstall use those resolved names.
func TestInstallCustomUnits(t *testing.T) {
	cfg := DefaultConfig()
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	l := layout.Layout{Root: cfg.Root}
	for _, d := range []string{l.Root, l.Airctl(), l.Etc()} {
		if err := fs.EnsureDir(d, 0o755, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	body := strings.TrimSuffix(validConfig, "}") + `,"units":{"agent":"airctl-host.service"}}`
	if err := fs.WriteFile(l.Config(), []byte(body), 0o600, 0, 0); err != nil {
		t.Fatal(err)
	}
	units := hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir))
	var out bytes.Buffer
	acc := hostfake.NewAccounts(fs)
	in := &Installer{Units: units, Directory: acc, Users: acc, Groups: acc, Files: fs, Snapshots: &snaps{}, Config: cfg,
		Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{}}
	ctx := context.Background()
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	if in.Config.Units.Agent != "airctl-host.service" || in.Config.Units.AgentSocket != "airctl-host.socket" {
		t.Fatalf("resolved units: %+v", in.Config.Units)
	}
	sock, _, err := fs.ReadFile(path.Join(cfg.UnitDir, "airctl-host.socket"), 1<<12)
	if err != nil || !strings.Contains(string(sock), "Service=airctl-host.service\n") {
		t.Fatalf("custom socket: %v\n%s", err, sock)
	}
	svc, _, err := fs.ReadFile(path.Join(cfg.UnitDir, "airctl-host.service"), 1<<16)
	if err != nil || !strings.Contains(string(svc), "Requires=airctl-host.socket\n") {
		t.Fatalf("custom service: %v\n%s", err, svc)
	}
	if ok, _ := fs.Exists(path.Join(cfg.UnitDir, DefaultAgentUnit)); ok {
		t.Fatal("default agent unit written")
	}
	calls := strings.Join(units.CallLog(), "\n")
	if !strings.Contains(calls, "start airctl-host.socket") || !strings.Contains(calls, "restart airctl-host.service") {
		t.Fatalf("calls:\n%s", calls)
	}
	units.Calls = nil
	if _, err := in.Rollback(ctx, ""); err != nil {
		t.Fatal(err)
	}
	rolled := strings.Join(units.CallLog(), "\n")
	if !strings.Contains(rolled, "stop airctl-host.service") || !strings.Contains(rolled, "stop airctl-host.socket") {
		t.Fatalf("rollback calls:\n%s", rolled)
	}
	if err := in.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"airctl-host.service", "airctl-host.socket"} {
		if ok, _ := fs.Exists(path.Join(cfg.UnitDir, u)); ok {
			t.Errorf("%s left after uninstall", u)
		}
	}
	if ok, _ := fs.Exists(l.Installed()); ok {
		t.Fatal("installed.json left after uninstall")
	}
}

// Changing units.agent and installing again retires the applied agent
// and socket, places the new names, and points Service= at the new agent.
func TestInstallRetiresRenamedUnits(t *testing.T) {
	cfg := DefaultConfig()
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	units := hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir))
	sn := &fileSnaps{fs: fs}
	var out bytes.Buffer
	acc := hostfake.NewAccounts(fs)
	in := &Installer{Units: units, Directory: acc, Users: acc, Groups: acc, Files: fs, Snapshots: sn, Config: cfg,
		Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{}}
	ctx := context.Background()
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	l := layout.Layout{Root: cfg.Root}
	first, _, err := fs.ReadFile(l.Installed(), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := ParseInstalled(first)
	if err != nil || applied.Units.Agent != DefaultAgentUnit || applied.Control {
		t.Fatalf("first installed: %+v %v", applied, err)
	}
	if err := rewriteAgent(t, fs, l.Config(), "airctl-host.service"); err != nil {
		t.Fatal(err)
	}
	in.Release = "1.2.4"
	units.Calls = nil
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("rename install: %v\n%s", err, out.String())
	}
	if ok, _ := fs.Exists(path.Join(cfg.UnitDir, DefaultAgentUnit)); ok {
		t.Fatal("old agent unit left")
	}
	if ok, _ := fs.Exists(path.Join(cfg.UnitDir, DefaultAgentSocket)); ok {
		t.Fatal("old agent socket left")
	}
	sock, _, err := fs.ReadFile(path.Join(cfg.UnitDir, "airctl-host.socket"), 1<<12)
	if err != nil || !strings.Contains(string(sock), "Service=airctl-host.service\n") {
		t.Fatalf("new socket: %v\n%s", err, sock)
	}
	calls := strings.Join(units.CallLog(), "\n")
	if !strings.Contains(calls, "stop "+DefaultAgentUnit) || !strings.Contains(calls, "stop "+DefaultAgentSocket) {
		t.Fatalf("retire calls:\n%s", calls)
	}
	got, _, err := fs.ReadFile(l.Installed(), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	applied, err = ParseInstalled(got)
	if err != nil || applied.Units.Agent != "airctl-host.service" || applied.Units.AgentSocket != "airctl-host.socket" {
		t.Fatalf("renamed installed: %+v %v", applied, err)
	}
	if err := in.Uninstall(ctx); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"airctl-host.service", "airctl-host.socket", DefaultAgentUnit, DefaultAgentSocket} {
		if ok, _ := fs.Exists(path.Join(cfg.UnitDir, u)); ok {
			t.Errorf("%s left after uninstall", u)
		}
	}
	if ok, _ := fs.Exists(l.Installed()); ok {
		t.Fatal("installed.json left after uninstall")
	}
	if ok, _ := fs.Exists(l.Config()); !ok {
		t.Fatal("uninstall removed config.json")
	}
}

// Rollback of a rename install restores the previous unit files and
// installed.json.
func TestRollbackRestoresAppliedUnits(t *testing.T) {
	cfg := DefaultConfig()
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	units := hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir))
	sn := &fileSnaps{fs: fs}
	var out bytes.Buffer
	acc := hostfake.NewAccounts(fs)
	in := &Installer{Units: units, Directory: acc, Users: acc, Groups: acc, Files: fs, Snapshots: sn, Config: cfg,
		Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{}}
	ctx := context.Background()
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("install: %v\n%s", err, out.String())
	}
	l := layout.Layout{Root: cfg.Root}
	oldInstalled, _, err := fs.ReadFile(l.Installed(), 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if err := rewriteAgent(t, fs, l.Config(), "airctl-host.service"); err != nil {
		t.Fatal(err)
	}
	in.Release = "1.2.4"
	if _, err := in.Install(ctx); err != nil {
		t.Fatalf("rename install: %v\n%s", err, out.String())
	}
	if _, err := in.Rollback(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if ok, _ := fs.Exists(path.Join(cfg.UnitDir, DefaultAgentUnit)); !ok {
		t.Fatal("rollback did not restore the previous agent unit")
	}
	if ok, _ := fs.Exists(path.Join(cfg.UnitDir, "airctl-host.service")); ok {
		t.Fatal("rollback left the renamed agent unit")
	}
	got, _, err := fs.ReadFile(l.Installed(), 1<<16)
	if err != nil || string(got) != string(oldInstalled) {
		t.Fatalf("installed.json after rollback: %v\n%s", err, got)
	}
}

// A failed install does not update installed.json.
func TestFailedInstallKeepsInstalled(t *testing.T) {
	cfg := DefaultConfig()
	fs := hostfake.NewFiles(path.Dir(cfg.Root), cfg.UnitDir, "/usr/local/lib", "/usr/local/bin", "/etc")
	units := hostfake.NewUnits(hostfake.NewUnitFiles(fs, cfg.UnitDir))
	var out bytes.Buffer
	acc := hostfake.NewAccounts(fs)
	in := &Installer{Units: units, Directory: acc, Users: acc, Groups: acc, Files: fs, Snapshots: &snaps{}, Config: cfg,
		Release: "1.2.3", Binary: []byte("ELF"), Out: &out, Clock: &hostfake.Clock{}}
	units.FailOn[DefaultAgentUnit] = true
	if _, err := in.Install(context.Background()); err == nil {
		t.Fatal("failed start accepted")
	}
	if ok, _ := fs.Exists(layout.Layout{Root: cfg.Root}.Installed()); ok {
		t.Fatal("failed install wrote installed.json")
	}
}

func rewriteAgent(t *testing.T, fs *hostfake.Files, config, agent string) error {
	t.Helper()
	b, _, err := fs.ReadFile(config, 1<<16)
	if err != nil {
		return err
	}
	c, err := ParseConfig(b)
	if err != nil {
		return err
	}
	c.Units.Agent = agent
	c.Units.AgentSocket = ""
	out, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return fs.WriteFile(config, append(out, '\n'), 0o600, 0, 0)
}

// fileSnaps captures hostfake files so rollback can restore them.
type fileSnaps struct {
	fs    *hostfake.Files
	m     *port.Manifest
	blobs map[string][]byte
	modes map[string]spi.FileInfo
	n     int
}

func (s *fileSnaps) Take(v string, now time.Time, files, dirs []string, units []port.UnitState) (*port.Manifest, error) {
	s.n++
	s.blobs = map[string][]byte{}
	s.modes = map[string]spi.FileInfo{}
	s.m = &port.Manifest{ID: fmt.Sprintf("s%d", s.n), Version: v, CreatedAt: now, Units: units}
	for _, p := range files {
		e := port.SnapshotEntry{Path: p, Kind: port.SnapAbsent}
		if b, info, err := s.fs.ReadFile(p, 1<<20); err == nil {
			if strings.HasPrefix(string(b), "symlink:") {
				e.Kind = port.SnapSymlink
				e.Target = strings.TrimPrefix(string(b), "symlink:")
			} else {
				e.Kind, e.Mode, e.UID, e.GID = port.SnapFile, info.Mode, info.UID, info.GID
				s.blobs[p] = append([]byte(nil), b...)
				s.modes[p] = info
			}
		}
		s.m.Entries = append(s.m.Entries, e)
	}
	for _, p := range dirs {
		if st, err := s.fs.Stat(p); err == nil && st.IsDir {
			s.m.Entries = append(s.m.Entries, port.SnapshotEntry{Path: p, Kind: port.SnapDir, Mode: st.Mode, UID: st.UID, GID: st.GID})
		}
	}
	return s.m, nil
}

func (s *fileSnaps) Load(string) (*port.Manifest, error) { return s.m, nil }
func (s *fileSnaps) Restore(_ *port.Manifest, e port.SnapshotEntry) error {
	switch e.Kind {
	case port.SnapAbsent:
		_ = s.fs.Remove(e.Path)
	case port.SnapDir:
		_ = s.fs.EnsureDir(e.Path, e.Mode, int(e.UID), int(e.GID))
	case port.SnapSymlink:
		_ = s.fs.Symlink(e.Target, e.Path)
	case port.SnapFile:
		info := s.modes[e.Path]
		return s.fs.WriteFile(e.Path, s.blobs[e.Path], info.Mode, int(info.UID), int(info.GID))
	}
	return nil
}
func (s *fileSnaps) Retire(string) error     { return nil }
func (s *fileSnaps) List() ([]string, error) { return []string{s.m.ID}, nil }

// The control service writes only its data directory: its configuration
// and its link bundle (.airctl/secrets/channels) are read-only to it.
func TestControlUnitWritesOnlyItsData(t *testing.T) {
	l := layout.Layout{Root: "/aircreach"}
	u, err := RenderControlService(l.Binary("1.0.0"), l.CTLServiceConfig(), l.ControlDB(), "airctl-ctl", "airctl-ctl", l.ControlData(), DefaultAgentSocket)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(u, "\nReadWritePaths=/aircreach/.airctl/data/control\n") || strings.Contains(u, l.Secrets()) {
		t.Fatalf("unit:\n%s", u)
	}
}
