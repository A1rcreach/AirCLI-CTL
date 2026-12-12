package identity

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/ctlstore"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakes"
)

// hosts is a fixed host account database (only consulted to bind).
type hosts struct {
	users map[string]port.HostUser
}

func (d hosts) User(name string) (port.HostUser, error) {
	if u, ok := d.users[name]; ok {
		return u, nil
	}
	return port.HostUser{}, fault.New(fault.NotFound, "no user")
}

type store struct{ s port.Store }

func (s store) Read(ctx context.Context, fn func(Repo) error) error {
	return s.s.Read(ctx, func(tx port.Tx) error { return fn(tx) })
}
func (s store) Write(ctx context.Context, fn func(Repo) error) error {
	return s.s.Write(ctx, func(tx port.Tx) error { return fn(tx) })
}

// plain is a test password scheme (the argon2id adapter has its own test).
type plain struct{}

func (plain) Hash(p string) (string, error) { return "plain:" + p, nil }
func (plain) Verify(h, p string) bool       { return h == "plain:"+p }

// roles knows the built-in roles and "deployer".
type roles struct{}

func (roles) RoleExists(_ context.Context, n string) error {
	if policy.BuiltinRole(n) || n == "deployer" {
		return nil
	}
	return fault.New(fault.NotFound, "no role %s", n)
}

// testSettings are run-time settings a test changes directly.
type testSettings struct{ v map[setting.Key]int64 }

func (s *testSettings) Int(_ context.Context, k setting.Key) (int64, error) {
	if v, ok := s.v[k]; ok {
		return v, nil
	}
	return setting.Of(k).Default, nil
}

func (s *testSettings) set(k setting.Key, v int64) {
	if s.v == nil {
		s.v = map[setting.Key]int64{}
	}
	s.v[k] = v
}

var admin = module.Grant{Decision: policy.Decision{Allow: true, Scope: policy.ScopeFull}}

// newModule has accounts alice (admin, host alice uid 1000), bob (user,
// host bob uid 1001) and carol (deployer, unbound).
func newModule(t *testing.T) (*Module, *fakes.Clock) {
	t.Helper()
	dir := hosts{users: map[string]port.HostUser{
		"root": {Name: "root", UID: 0}, "airctl-ctl": {Name: "airctl-ctl", UID: 900},
		"alice": {Name: "alice", UID: 1000}, "bob": {Name: "bob", UID: 1001}, "dave": {Name: "dave", UID: 1003},
	}}
	clk := &fakes.Clock{}
	db := ctlstore.New(t, "test")
	if err := db.Write(context.Background(), func(tx port.Tx) error {
		return tx.CreateRole(policy.Role{Name: "deployer", CreatedBy: "root"}, policy.Version{Role: "deployer", Version: 1, Source: policy.SourceEdit, CreatedBy: "root"})
	}); err != nil {
		t.Fatal(err)
	}
	m := &Module{Env: module.Env{Clock: clk, IDs: &fakes.IDs{}}, Store: store{db}, Hosts: dir, Passwords: plain{},
		Roles: roles{}, ServiceUID: 900, Sessions: Sessions{TTL: time.Hour},
		KeyGen: fakes.SigningKeys{}, Settings: &testSettings{}}
	ctx := context.Background()
	root := RootCaller()
	for _, a := range []api.AccountCreateParams{{Name: "alice", Roles: []string{"admin"}, Host: "alice"}, {Name: "bob", Roles: []string{"user"}, Host: "bob"}, {Name: "carol", Roles: []string{"deployer"}}} {
		if _, err := m.accountCreate(&module.Call{Ctx: ctx, Caller: root, Grant: admin, Params: &a}); err != nil {
			t.Fatal(err)
		}
	}
	return m, clk
}

func call(ctx context.Context, s module.Caller, params any) *module.Call {
	return &module.Call{Ctx: ctx, Caller: s, Params: params}
}

func named(ctx context.Context, name string, params any) *module.Call {
	return &module.Call{Ctx: ctx, Caller: RootCaller(), Grant: module.Grant{Decision: admin.Decision,
		Resource: policy.Resource{Kind: policy.Account, Name: name, Owner: name}}, Params: params}
}

// Local connections: root is admin, the CTL service is itself, a bound
// uid is its account, an unbound uid or a disabled account is refused;
// no host group or uid range matters.
func TestResolve(t *testing.T) {
	m, _ := newModule(t)
	ctx := context.Background()
	if s, err := m.ResolveUID(ctx, 0); err != nil || s.User != "root" || !slices.Equal(s.Roles, []string{policy.RoleAdmin}) {
		t.Fatalf("root: %+v %v", s, err)
	}
	if s, err := m.ResolveUID(ctx, 900); err == nil {
		t.Fatalf("the CTL service's own uid resolved: %+v", s)
	}
	if s, err := m.ResolveUID(ctx, 1001); err != nil || s.User != "bob" || !slices.Equal(s.Roles, []string{"user"}) || s.Host != "bob" {
		t.Fatalf("bob: %+v %v", s, err)
	}
	if _, err := m.ResolveUID(ctx, 1003); err == nil {
		t.Fatal("unbound uid resolved")
	}
	if _, err := m.change(true, func(a *port.Account, _ any) error { a.Disabled = true; return nil })(named(ctx, "bob", &api.NameParams{Name: "bob"})); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ResolveUID(ctx, 1001); err == nil {
		t.Fatal("disabled account resolved")
	}
	if _, err := m.bind(named(ctx, "carol", &api.AccountBindParams{Name: "carol", Host: "alice"})); fault.KindOf(err) != fault.Conflict {
		t.Fatalf("host bound twice: %v", err)
	}
	if _, err := m.bind(named(ctx, "carol", &api.AccountBindParams{Name: "carol", Host: "root"})); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("root bound: %v", err)
	}
	if _, err := m.accountCreate(named(ctx, "root", &api.AccountCreateParams{Name: "root", Roles: []string{"admin"}})); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("reserved name: %v", err)
	}
	if _, err := m.accountCreate(named(ctx, "eve", &api.AccountCreateParams{Name: "eve", Roles: []string{"ghost"}})); fault.KindOf(err) != fault.NotFound {
		t.Fatalf("unknown role: %v", err)
	}
}

// Sign-in issues a token bound to the account and an expiry; only the CTL
// service may sign in; any enabled account with a password can, bound or
// not.
func TestLoginAndRepresent(t *testing.T) {
	m, clk := newModule(t)
	ctx := context.Background()
	ctl := module.Caller{Via: ViaWeb}
	alice, _ := m.ResolveUID(ctx, 1000)
	for _, u := range []string{"alice", "carol"} {
		if _, err := m.passwd(call(ctx, alice, &api.PasswdParams{User: u, Password: "long enough password"})); err != nil {
			t.Fatalf("passwd %s: %v", u, err)
		}
	}
	if _, err := m.passwd(call(ctx, alice, &api.PasswdParams{User: "mallory", Password: "long enough password"})); fault.KindOf(err) != fault.NotFound {
		t.Fatalf("passwd for no account: %v", err)
	}
	if _, err := m.login(call(ctx, alice, &api.LoginParams{User: "alice", Password: "long enough password"})); fault.KindOf(err) != fault.Denied {
		t.Fatalf("login from a user connection: %v", err)
	}
	for _, c := range []struct{ user, pw string }{{"alice", "wrong"}, {"bob", "long enough password"}, {"root", "x"}, {"mallory", "x"}} {
		if _, err := m.login(call(ctx, ctl, &api.LoginParams{User: c.user, Password: c.pw})); fault.KindOf(err) != fault.Denied {
			t.Errorf("login %s: %v", c.user, err)
		}
	}
	res, err := m.login(call(ctx, ctl, &api.LoginParams{User: "carol", Password: "long enough password"}))
	if err != nil {
		t.Fatal(err)
	}
	lr := res.(api.LoginResult)
	s, err := m.Bearer(ctx, lr.Token, did.CTLService, "web")
	if err != nil || s.User != "carol" || !slices.Equal(s.Roles, []string{"deployer"}) || s.Delegate != did.CTLService || s.Via != "web" {
		t.Fatalf("represent: %+v %v", s, err)
	}
	if _, err := m.login(call(ctx, module.Caller{Via: ViaCLI}, &api.LoginParams{User: "carol", Password: "long enough password"})); fault.KindOf(err) != fault.Denied {
		t.Errorf("login on ctl.sock: %v", err)
	}
	if _, err := m.Bearer(ctx, "forged", did.CTLService, "web"); fault.KindOf(err) != fault.Denied {
		t.Errorf("forged token: %v", err)
	}
	clk.Advance(2 * time.Hour)
	if _, err := m.Bearer(ctx, lr.Token, did.CTLService, "web"); fault.KindOf(err) != fault.Denied {
		t.Errorf("expired token: %v", err)
	}
}

// Disabling or deleting an account revokes its sessions at once; a
// deleted host account is unbound (the role reset of a deleted custom
// role is the policy module's, in the same transaction).
func TestAccountChangesRevokeSessions(t *testing.T) {
	for _, op := range []func(m *Module) module.Handler{
		func(m *Module) module.Handler { return m.accountOps()[2].Handler }, // delete
		func(m *Module) module.Handler { return m.accountOps()[3].Handler }, // disable
	} {
		m, _ := newModule(t)
		ctx := context.Background()
		ctl := module.Caller{Via: ViaWeb}
		alice, _ := m.ResolveUID(ctx, 1000)
		_, _ = m.passwd(call(ctx, alice, &api.PasswdParams{User: "carol", Password: "long enough password"}))
		res, err := m.login(call(ctx, ctl, &api.LoginParams{User: "carol", Password: "long enough password"}))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := op(m)(named(ctx, "carol", &api.NameParams{Name: "carol"})); err != nil {
			t.Fatal(err)
		}
		if _, err := m.Bearer(ctx, res.(api.LoginResult).Token, did.CTLService, "web"); fault.KindOf(err) != fault.Denied {
			t.Errorf("session survived: %v", err)
		}
	}
	m, _ := newModule(t)
	ctx := context.Background()
	if err := m.HostUserDeleted(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ResolveUID(ctx, 1001); err == nil {
		t.Error("deleted host account still bound")
	}
}

// A second factor is bound only after a first valid code; login then
// needs a fresh code (each code works once); removing it needs a code on
// one's own account, an administrator needs none.
func TestTOTPBindLoginAndRemove(t *testing.T) {
	m, clk := newModule(t)
	clk.Set(time.Unix(1_700_000_000, 0))
	ctx := context.Background()
	ctl := module.Caller{Via: ViaWeb}
	alice, _ := m.ResolveUID(ctx, 1000)
	pw := "long enough password"
	if _, err := m.totpBegin(call(ctx, alice, &api.Empty{})); fault.KindOf(err) != fault.Conflict {
		t.Fatalf("begin without a password: %v", err)
	}
	if _, err := m.totpBegin(call(ctx, RootCaller(), &api.Empty{})); fault.KindOf(err) != fault.Conflict {
		t.Fatalf("root has no account: %v", err)
	}
	_, _ = m.passwd(call(ctx, alice, &api.PasswdParams{User: "alice", Password: pw}))
	res, err := m.totpBegin(call(ctx, alice, &api.Empty{}))
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := did.DecodeSecret(res.(api.TOTPBeginResult).Secret)
	code := func() string { return did.Code(secret, did.Step(clk.Now())) }
	// pending: login still works without a code
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{User: "alice", Password: pw})); err != nil {
		t.Fatalf("pending factor enforced: %v", err)
	}
	if _, err := m.totpConfirm(call(ctx, alice, &api.TOTPCodeParams{Code: "000000"})); fault.KindOf(err) != fault.Invalid && code() != "000000" {
		t.Fatalf("wrong code bound: %v", err)
	}
	if _, err := m.totpConfirm(call(ctx, alice, &api.TOTPCodeParams{Code: code()})); err != nil {
		t.Fatal(err)
	}
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{User: "alice", Password: pw})); fault.KindOf(err) != fault.Denied {
		t.Fatalf("login without code: %v", err)
	}
	clk.Advance(30 * time.Second)
	c := code()
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{User: "alice", Password: pw, TOTP: c})); err != nil {
		t.Fatalf("login with code: %v", err)
	}
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{User: "alice", Password: pw, TOTP: c})); fault.KindOf(err) != fault.Denied {
		t.Fatalf("code replayed: %v", err)
	}
	self := &module.Call{Ctx: ctx, Caller: alice, Params: &api.TOTPDisableParams{User: "alice"}}
	if _, err := m.totpDisable(self); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("removed without code: %v", err)
	}
	admin := &module.Call{Ctx: ctx, Caller: alice, Params: &api.TOTPDisableParams{User: "alice"},
		Grant: module.Grant{Decision: policy.Decision{Allow: true, Scope: policy.ScopeFull}}}
	if _, err := m.totpDisable(admin); err != nil {
		t.Fatal(err)
	}
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{User: "alice", Password: pw})); err != nil {
		t.Fatalf("login after removal: %v", err)
	}
}

// Five failures in a row lock the account for 15 minutes, even against
// the right password; a new password lifts the lock.
func TestLoginLockout(t *testing.T) {
	m, clk := newModule(t)
	clk.Set(time.Unix(1_700_000_000, 0))
	ctx := context.Background()
	ctl := module.Caller{Via: ViaWeb}
	alice, _ := m.ResolveUID(ctx, 1000)
	pw := "long enough password"
	_, _ = m.passwd(call(ctx, alice, &api.PasswdParams{User: "alice", Password: pw}))
	for i := 0; i < did.MaxFailures; i++ {
		_, _ = m.login(call(ctx, ctl, &api.LoginParams{User: "alice", Password: "wrong"}))
	}
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{User: "alice", Password: pw})); fault.KindOf(err) != fault.Denied {
		t.Fatalf("locked account signed in: %v", err)
	}
	clk.Advance(did.LockFor)
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{User: "alice", Password: pw})); err != nil {
		t.Fatalf("lock did not expire: %v", err)
	}
	for i := 0; i < did.MaxFailures; i++ {
		_, _ = m.login(call(ctx, ctl, &api.LoginParams{User: "alice", Password: "wrong"}))
	}
	_, _ = m.passwd(call(ctx, alice, &api.PasswdParams{User: "alice", Password: pw}))
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{User: "alice", Password: pw})); err != nil {
		t.Fatalf("new password did not lift the lock: %v", err)
	}
}

func (roles) Change(_, _ []policy.Rule, accounts int64) api.RoleChange {
	return api.RoleChange{Accounts: accounts}
}
