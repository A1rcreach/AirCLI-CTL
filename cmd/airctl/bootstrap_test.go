package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/install"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/layout"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// fakeStore is the control service's account store as admin install sees
// it through the local socket.
type fakeStore struct {
	accounts  []api.AccountInfo
	passwords map[string]string
	calls     []api.Op
	fail      api.Op
}

// initialPasswordFile is where the default root keeps a generated
// initial password.
var initialPasswordFile = layout.Layout{Root: layout.DefaultRoot}.InitialPassword()

func (s *fakeStore) Call(op api.Op, params any, out any) error {
	s.calls = append(s.calls, op)
	if op == s.fail {
		return errors.New("refused")
	}
	switch op {
	case api.OpIdentityAccountList:
		*out.(*[]api.AccountInfo) = slices.Clone(s.accounts)
	case api.OpIdentityAccountCreate:
		p := params.(api.AccountCreateParams)
		s.accounts = append(s.accounts, api.AccountInfo{Name: p.Name})
	case api.OpAccessGrantCreate:
		p := params.(api.AccessGrantCreateParams)
		if p.Source == port.GrantRole {
			for i := range s.accounts {
				if s.accounts[i].Name == p.Account {
					s.accounts[i].Roles = append(s.accounts[i].Roles, p.Role)
				}
			}
		}
	case api.OpIdentityPasswd:
		p := params.(api.PasswdParams)
		if s.passwords == nil {
			s.passwords = map[string]string{}
		}
		s.passwords[p.Account] = p.Password
		for i := range s.accounts {
			if s.accounts[i].Name == p.Account {
				s.accounts[i].Password = true
			}
		}
	}
	return nil
}

type written struct{ files map[string]string }

func (w *written) write(p string, data []byte) error {
	if w.files == nil {
		w.files = map[string]string{}
	}
	w.files[p] = string(data)
	return nil
}

func secret(n int) []byte { return bytes.Repeat([]byte{0xA5}, n) }

// An empty account store gets exactly one administrator, named admin by
// default, with a generated password that lands in the root-only file
// and never in the output; a second run (an upgrade) changes nothing.
func TestAdminBootstrapEmptyStore(t *testing.T) {
	t.Parallel()
	s, w := &fakeStore{}, &written{}
	var out bytes.Buffer
	b := adminBootstrap{User: DefaultAdminUser, PasswordFile: initialPasswordFile, WriteFile: w.write, Secret: secret, Out: &out}
	if err := b.run(s); err != nil {
		t.Fatal(err)
	}
	if len(s.accounts) != 1 || s.accounts[0].Name != "admin" || !slices.Equal(s.accounts[0].Roles, []string{port.RoleAdmin}) {
		t.Fatalf("accounts %+v", s.accounts)
	}
	pw := s.passwords["admin"]
	if len(pw) < minAdminPassword {
		t.Fatalf("password %d characters", len(pw))
	}
	if w.files[initialPasswordFile] != "account admin\npassword "+pw+"\n" {
		t.Fatalf("file %q", w.files[initialPasswordFile])
	}
	if strings.Contains(out.String(), pw) || !strings.Contains(out.String(), initialPasswordFile) {
		t.Fatalf("output %q", out.String())
	}
	s.calls, out = nil, bytes.Buffer{}
	if err := b.run(s); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.calls, []api.Op{api.OpIdentityAccountList}) || !strings.Contains(out.String(), "kept (administrators: admin)") {
		t.Fatalf("second run: %v %q", s.calls, out.String())
	}
}

// --admin-user names the administrator; --admin-password-stdin gives its
// password, and no file is written.
func TestAdminBootstrapNamedWithPassword(t *testing.T) {
	t.Parallel()
	s, w := &fakeStore{}, &written{}
	var out bytes.Buffer
	b := adminBootstrap{User: "aircreach", Password: []byte("correct horse battery"), PasswordFile: initialPasswordFile, WriteFile: w.write, Secret: secret, Out: &out}
	if err := b.run(s); err != nil {
		t.Fatal(err)
	}
	if len(s.accounts) != 1 || s.accounts[0].Name != "aircreach" || s.passwords["aircreach"] != "correct horse battery" || len(w.files) != 0 {
		t.Fatalf("%+v %v %v", s.accounts, s.passwords, w.files)
	}
	if strings.Contains(out.String(), "correct horse") {
		t.Fatalf("output %q", out.String())
	}
}

// A store that already holds accounts is never touched: no admin is
// added beside an existing administrator (aircreach), no password is
// reset, and a store without administrators is reported, not changed.
func TestAdminBootstrapKeepsExistingStore(t *testing.T) {
	t.Parallel()
	for name, accounts := range map[string][]api.AccountInfo{
		"administrator": {{Name: "aircreach", Roles: []string{port.RoleAdmin}, Password: true}},
		"no admin":      {{Name: "alice", Roles: []string{"user"}, Password: true}},
		"passwordless":  {{Name: "admin", Roles: []string{port.RoleAdmin}, Password: false}, {Name: "bob"}},
	} {
		s, w := &fakeStore{accounts: accounts}, &written{}
		var out bytes.Buffer
		if err := (adminBootstrap{User: "admin", PasswordFile: initialPasswordFile, WriteFile: w.write, Secret: secret, Out: &out}).run(s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !slices.Equal(s.calls, []api.Op{api.OpIdentityAccountList}) || len(w.files) != 0 || len(s.accounts) != len(accounts) {
			t.Fatalf("%s: %v %v %+v", name, s.calls, w.files, s.accounts)
		}
	}
}

// A bootstrap that created the account but did not set its password (the
// store holds that administrator alone, without a password) resumes.
func TestAdminBootstrapResumes(t *testing.T) {
	t.Parallel()
	s, w := &fakeStore{fail: api.OpIdentityPasswd}, &written{}
	var out bytes.Buffer
	b := adminBootstrap{User: "admin", PasswordFile: initialPasswordFile, WriteFile: w.write, Secret: secret, Out: &out}
	if err := b.run(s); err == nil {
		t.Fatal("a failed password reported success")
	}
	s.fail, s.calls = "", nil
	if err := b.run(s); err != nil {
		t.Fatal(err)
	}
	if len(s.accounts) != 1 || !s.accounts[0].Password || slices.Contains(s.calls, api.OpIdentityAccountCreate) {
		t.Fatalf("%+v %v", s.accounts, s.calls)
	}
}

// --admin-user follows the account name rules and refuses reserved names;
// --admin-password-stdin takes one line of 12..1024 characters.
func TestAdminFlagsChecks(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"admin", "aircreach", "ops_admin"} {
		if err := checkAdminUser(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "root", "control-service", "remote-cli", "Admin", "a b", "1admin"} {
		if err := checkAdminUser(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if pw, err := readAdminPassword(strings.NewReader("a long password\n")); err != nil || string(pw) != "a long password" {
		t.Fatalf("%q %v", pw, err)
	}
	if _, err := readAdminPassword(strings.NewReader("short\n")); err == nil {
		t.Fatal("short password accepted")
	}
}

// The gateway program: nothing without the gateway module (and its flags
// refused); --gateway-program may not name the managed directory
// (<root>/.airctl/programs) nor contradict gateway.program; --gateway-source
// only feeds the managed program. The control service's configuration is
// read from the same tree.
func TestEnsureGatewayProgramDecisions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var out bytes.Buffer
	off := install.DefaultConfig()
	off.Root = t.TempDir()
	if err := ensureGatewayProgram(ctx, &out, off, installOptions{}); err != nil || out.Len() != 0 {
		t.Fatalf("module off: %v %q", err, out.String())
	}
	if err := ensureGatewayProgram(ctx, &out, off, installOptions{gatewaySource: "/srv/mirror"}); err == nil {
		t.Fatal("--gateway-source without the module accepted")
	}
	on := install.DefaultConfig()
	on.Root = t.TempDir()
	if err := on.SetGatewayListen(":80", ":320"); err == nil {
		t.Fatal("gateway without web")
	}
	on.Web = &install.WebConfig{DelegateUser: "airctl-ctl", Channel: install.ChannelConfig{Mode: install.ChannelUnix}}
	if err := on.SetGatewayListen(":80", ":320"); err != nil {
		t.Fatal(err)
	}
	l := layout.Layout{Root: on.Root}
	if err := ensureGatewayProgram(ctx, &out, on, installOptions{gatewayProgram: filepath.Join(l.Programs(), "mine")}); err == nil || !strings.Contains(err.Error(), l.Programs()) {
		t.Fatalf("--gateway-program in the managed directory: %v", err)
	}
	if err := os.MkdirAll(l.Etc(), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := `{"allowed_hosts":["ctl.example"],"listen":{"mode":"tcp","addr":"127.0.0.1:8099"},"agent":{"mode":"unix","socket":"/run/airctl/api.sock"},"session_ttl_seconds":3600,"read_only":false,"gateway":{"program":"/opt/gw/gateway"}}`
	if err := os.WriteFile(l.CTLServiceConfig(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureGatewayProgram(ctx, &out, on, installOptions{gatewayProgram: "/opt/other/gateway"}); err == nil || !strings.Contains(err.Error(), "/opt/gw/gateway") {
		t.Fatalf("contradicting --gateway-program: %v", err)
	}
	if err := ensureGatewayProgram(ctx, &out, on, installOptions{gatewaySource: "/srv/mirror"}); err == nil {
		t.Fatal("--gateway-source for a program of the operator's accepted")
	}
}

// Without a web section the host agent still has a default units.control,
// but daemonSettings and ctlUnit report no control service.
func TestDaemonSettingsWithoutWeb(t *testing.T) {
	t.Parallel()
	cfg := install.DefaultConfig()
	if cfg.Units.Control != install.DefaultControlUnit {
		t.Fatalf("default units.control %q", cfg.Units.Control)
	}
	if ctlUnit(cfg) != "" || daemonSettings(cfg).ControlUnit != "" {
		t.Fatalf("control unit without web: ctl %q settings %q", ctlUnit(cfg), daemonSettings(cfg).ControlUnit)
	}
	cfg.Web = &install.WebConfig{DelegateUser: "airctl-ctl", Channel: install.ChannelConfig{Mode: install.ChannelUnix}}
	if ctlUnit(cfg) != install.DefaultControlUnit || daemonSettings(cfg).ControlUnit != install.DefaultControlUnit {
		t.Fatalf("control unit with web: ctl %q settings %q", ctlUnit(cfg), daemonSettings(cfg).ControlUnit)
	}
}

// With an applied record, the daemon consumes those names and refuses to
// start when config.json names a different set.
func TestDaemonAppliedUnits(t *testing.T) {
	t.Parallel()
	cfg := install.DefaultConfig()
	l := layout.Layout{Root: cfg.Root}
	fs := hostfake.NewFiles(l.Etc())
	got, err := applyInstalled(fs, cfg)
	if err != nil || got.Units != cfg.Units {
		t.Fatalf("no record: %+v %v", got.Units, err)
	}
	if err := install.SaveInstalled(fs, l.Installed(), install.DesiredInstalled(cfg)); err != nil {
		t.Fatal(err)
	}
	got, err = applyInstalled(fs, cfg)
	if err != nil || got.Units.Agent != cfg.Units.Agent {
		t.Fatalf("matching record: %+v %v", got.Units, err)
	}
	cfg.Units.Agent = "airctl-host.service"
	cfg.Units.AgentSocket = "airctl-host.socket"
	if _, err := applyInstalled(fs, cfg); err == nil || !strings.Contains(err.Error(), "admin install") {
		t.Fatalf("desired units differ: %v", err)
	}
}
