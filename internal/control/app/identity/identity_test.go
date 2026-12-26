package identity

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/ctlstore"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/setting"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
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

// testSettings are run-time settings a test changes directly.
type testSettings struct{ v map[setting.Key]int64 }

func (s *testSettings) Int(_ context.Context, k setting.Key) (int64, error) {
	if v, ok := s.v[k]; ok {
		return v, nil
	}
	n, err := setting.IntValue((&Module{}).Settings().Default(k))
	return n, err
}

func (s *testSettings) set(k setting.Key, v int64) {
	if s.v == nil {
		s.v = map[setting.Key]int64{}
	}
	s.v[k] = v
}

var admin = module.Grant{Decision: module.Decision{Allow: true}}

// newModule has accounts alice (admin, host alice uid 1000), bob (user,
// host bob uid 1001) and carol (deployer, unbound).
func newModule(t *testing.T) (*Module, *hostfake.Clock) {
	t.Helper()
	dir := hosts{users: map[string]port.HostUser{
		"root": {Name: "root", UID: 0}, "airctl-ctl": {Name: "airctl-ctl", UID: 900},
		"alice": {Name: "alice", UID: 1000}, "bob": {Name: "bob", UID: 1001}, "dave": {Name: "dave", UID: 1003},
	}}
	clk := &hostfake.Clock{}
	db := ctlstore.New(t, "test")
	if err := db.Write(context.Background(), func(tx port.Tx) error {
		return tx.CreateRole(port.Role{Name: "deployer", CreatedBy: "root"}, port.RoleVersion{Role: "deployer", Version: 1, Source: port.SourceEdit, CreatedBy: "root"})
	}); err != nil {
		t.Fatal(err)
	}
	m := &Module{Env: module.Env{Clock: clk, IDs: &hostfake.IDs{}}, Store: store{db}, Hosts: dir, Passwords: plain{},
		ServiceUID: 900, Sessions: Sessions{TTL: time.Hour},
		Values: &testSettings{}, Sealer: &hostfake.Sealer{}, Decoy: "plain:decoy"}
	ctx := context.Background()
	root := RootCaller()
	for _, name := range []string{"alice", "bob", "carol"} {
		a := api.AccountCreateParams{Name: name}
		if _, err := m.accountCreate(module.TypedCall[api.AccountCreateParams]{Call: &module.Call{Ctx: ctx, Caller: root, Grant: admin, Params: &a}, Params: &a}); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"alice", "bob"} {
		if _, err := m.bind(named(ctx, name, &api.AccountBindParams{Name: name, Host: name})); err != nil {
			t.Fatal(err)
		}
	}
	return m, clk
}

func call[P any](ctx context.Context, s module.Caller, params *P) module.TypedCall[P] {
	return module.TypedCall[P]{Call: &module.Call{Ctx: ctx, Caller: s, Params: params}, Params: params}
}

func named[P any](ctx context.Context, name string, params *P) module.TypedCall[P] {
	return module.TypedCall[P]{
		Call: &module.Call{Ctx: ctx, Caller: RootCaller(), Grant: module.Grant{Decision: admin.Decision,
			Resource: module.OwnedResource(module.Account, name, name)}, Params: params},
		Params: params,
	}
}

// Local connections: root is admin, the control service is itself, a bound
// uid is its account, an unbound uid or a disabled account is refused;
// no host group or uid range matters.
func TestResolve(t *testing.T) {
	t.Parallel()
	m, _ := newModule(t)
	ctx := context.Background()
	if s, err := m.ResolveUID(ctx, 0); err != nil || s.User != "root" {
		t.Fatalf("root: %+v %v", s, err)
	}
	if s, err := m.ResolveUID(ctx, 900); err == nil {
		t.Fatalf("the control service's own uid resolved: %+v", s)
	}
	if s, err := m.ResolveUID(ctx, 1001); err != nil || s.User != "bob" || s.Host != "bob" {
		t.Fatalf("bob: %+v %v", s, err)
	}
	if _, err := m.ResolveUID(ctx, 1003); err == nil {
		t.Fatal("unbound uid resolved")
	}
	if _, err := m.change(true, func(a *port.Account) error { a.Disabled = true; return nil })(named(ctx, "bob", &api.NameParams{Name: "bob"})); err != nil {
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
	if _, err := m.accountCreate(named(ctx, "root", &api.AccountCreateParams{Name: "root"})); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("reserved name: %v", err)
	}
}

// Sign-in issues a token bound to the account and an expiry; only the control
// service may sign in; any enabled account with a password can, bound or
// not.
func TestLoginAndRepresent(t *testing.T) {
	t.Parallel()
	m, clk := newModule(t)
	ctx := context.Background()
	ctl := module.Caller{Via: ViaWeb}
	alice, _ := m.ResolveUID(ctx, 1000)
	for _, u := range []string{"alice", "carol"} {
		if _, err := m.passwd(call(ctx, alice, &api.PasswdParams{Account: u, Password: "long enough password"})); err != nil {
			t.Fatalf("passwd %s: %v", u, err)
		}
	}
	if _, err := m.passwd(call(ctx, alice, &api.PasswdParams{Account: "mallory", Password: "long enough password"})); fault.KindOf(err) != fault.NotFound {
		t.Fatalf("passwd for no account: %v", err)
	}
	if _, err := m.login(call(ctx, alice, &api.LoginParams{Account: "alice", Password: "long enough password"})); fault.KindOf(err) != fault.Denied {
		t.Fatalf("login from a user connection: %v", err)
	}
	for _, c := range []struct{ user, pw string }{{"alice", "wrong"}, {"bob", "long enough password"}, {"root", "x"}, {"mallory", "x"}} {
		if _, err := m.login(call(ctx, ctl, &api.LoginParams{Account: c.user, Password: c.pw})); fault.KindOf(err) != fault.Denied {
			t.Errorf("login %s: %v", c.user, err)
		}
	}
	res, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "carol", Password: "long enough password"}))
	if err != nil {
		t.Fatal(err)
	}
	lr := res.(api.LoginResult)
	s, err := m.Bearer(ctx, lr.Token, did.CTLService, "web")
	if err != nil || s.User != "carol" || s.Delegate != did.CTLService || s.Via != "web" {
		t.Fatalf("represent: %+v %v", s, err)
	}
	if _, err := m.login(call(ctx, module.Caller{Via: ViaCLI}, &api.LoginParams{Account: "carol", Password: "long enough password"})); fault.KindOf(err) != fault.Denied {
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
	t.Parallel()
	for _, op := range []func(m *Module) module.Handler{
		func(m *Module) module.Handler { return m.accountOps()[2].Handler }, // delete
		func(m *Module) module.Handler { return m.accountOps()[3].Handler }, // disable
	} {
		m, _ := newModule(t)
		ctx := context.Background()
		ctl := module.Caller{Via: ViaWeb}
		alice, _ := m.ResolveUID(ctx, 1000)
		_, _ = m.passwd(call(ctx, alice, &api.PasswdParams{Account: "carol", Password: "long enough password"}))
		res, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "carol", Password: "long enough password"}))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := op(m)(named(ctx, "carol", &api.NameParams{Name: "carol"}).Call); err != nil {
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
	t.Parallel()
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
	_, _ = m.passwd(call(ctx, alice, &api.PasswdParams{Account: "alice", Password: pw}))
	res, err := m.totpBegin(call(ctx, alice, &api.Empty{}))
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := did.DecodeSecret(res.(api.TOTPBeginResult).Secret)
	code := func() string { return did.Code(secret, did.Step(clk.Now())) }
	// pending: login still works without a code
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: pw})); err != nil {
		t.Fatalf("pending factor enforced: %v", err)
	}
	if _, err := m.totpConfirm(call(ctx, alice, &api.TOTPCodeParams{Code: "000000"})); fault.KindOf(err) != fault.Invalid && code() != "000000" {
		t.Fatalf("wrong code bound: %v", err)
	}
	if _, err := m.totpConfirm(call(ctx, alice, &api.TOTPCodeParams{Code: code()})); err != nil {
		t.Fatal(err)
	}
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: pw})); fault.KindOf(err) != fault.Denied {
		t.Fatalf("login without code: %v", err)
	}
	clk.Advance(30 * time.Second)
	c := code()
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: pw, TOTP: c})); err != nil {
		t.Fatalf("login with code: %v", err)
	}
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: pw, TOTP: c})); fault.KindOf(err) != fault.Denied {
		t.Fatalf("code replayed: %v", err)
	}
	selfParams := &api.TOTPDisableParams{Account: "alice"}
	self := module.TypedCall[api.TOTPDisableParams]{Call: &module.Call{Ctx: ctx, Caller: alice, Params: selfParams}, Params: selfParams}
	if _, err := m.totpDisable(self); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("removed without code: %v", err)
	}
	adminParams := &api.TOTPDisableParams{Account: "alice"}
	admin := module.TypedCall[api.TOTPDisableParams]{
		Call: &module.Call{Ctx: ctx, Caller: alice, Params: adminParams,
			Grant: module.Grant{Decision: module.Decision{Allow: true}}},
		Params: adminParams,
	}
	if _, err := m.totpDisable(admin); err != nil {
		t.Fatal(err)
	}
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: pw})); err != nil {
		t.Fatalf("login after removal: %v", err)
	}
}

// TestLockoutDefaults: by default five failures in a row lock the
// account for 15 minutes, even against the right password; a new
// password lifts the lock.
func TestLockoutDefaults(t *testing.T) {
	t.Parallel()
	m, clk := newModule(t)
	clk.Set(time.Unix(1_700_000_000, 0))
	ctx := context.Background()
	ctl := module.Caller{Via: ViaWeb}
	alice, _ := m.ResolveUID(ctx, 1000)
	pw := "long enough password"
	_, _ = m.passwd(call(ctx, alice, &api.PasswdParams{Account: "alice", Password: pw}))
	for i := 0; i < 5; i++ {
		_, _ = m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: "wrong"}))
	}
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: pw})); fault.KindOf(err) != fault.Denied {
		t.Fatalf("locked account signed in: %v", err)
	}
	clk.Advance(15*time.Minute - time.Second)
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: pw})); fault.KindOf(err) != fault.Denied {
		t.Fatalf("lock shorter than 15 minutes: %v", err)
	}
	clk.Advance(time.Second)
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: pw})); err != nil {
		t.Fatalf("lock did not expire: %v", err)
	}
	for i := 0; i < 5; i++ {
		_, _ = m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: "wrong"}))
	}
	_, _ = m.passwd(call(ctx, alice, &api.PasswdParams{Account: "alice", Password: pw}))
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: pw})); err != nil {
		t.Fatalf("new password did not lift the lock: %v", err)
	}
}

// TestLockoutHotReload: a changed lockout setting applies to the next
// failure, with no restart.
func TestLockoutHotReload(t *testing.T) {
	t.Parallel()
	m, clk := newModule(t)
	clk.Set(time.Unix(1_700_000_000, 0))
	ctx := context.Background()
	ctl := module.Caller{Via: ViaWeb}
	alice, _ := m.ResolveUID(ctx, 1000)
	pw := "long enough password"
	_, _ = m.passwd(call(ctx, alice, &api.PasswdParams{Account: "alice", Password: pw}))
	set := m.Values.(*testSettings)
	set.set(LoginMaxFailures, 3)
	set.set(LoginLockSeconds, 60)
	for i := 0; i < 2; i++ {
		_, _ = m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: "wrong"}))
	}
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: pw})); err != nil {
		t.Fatalf("locked before the third failure: %v", err)
	}
	for i := 0; i < 3; i++ {
		_, _ = m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: "wrong"}))
	}
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: pw})); fault.KindOf(err) != fault.Denied {
		t.Fatalf("three failures did not lock: %v", err)
	}
	clk.Advance(time.Minute)
	if _, err := m.login(call(ctx, ctl, &api.LoginParams{Account: "alice", Password: pw})); err != nil {
		t.Fatalf("a 60 s lock did not expire: %v", err)
	}
}

// TestLockoutConfigurableBounds: the lockout settings default to 5 and
// 900 s and refuse values outside 3..20 and 60..86400.
func TestLockoutConfigurableBounds(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		k             setting.Key
		def, min, max int64
	}{{LoginMaxFailures, 5, 3, 20}, {LoginLockSeconds, 900, 60, 86400}} {
		var d setting.Desc
		for _, it := range (&Module{}).Settings().Items {
			if it.Key == c.k {
				d = it
			}
		}
		ok := func(v int64) bool { _, err := d.Check(fmt.Sprint(v)); return err == nil }
		got, err := setting.IntValue(d.Default)
		if err != nil || got != c.def || !ok(c.min) || !ok(c.max) || ok(c.min-1) || ok(c.max+1) {
			t.Errorf("%s: %+v", c.k, d)
		}
	}
}

// TestTOTPSecretEncryptedAtRest: the pending and the bound secret are
// stored sealed to (identity_accounts, account, totp): the stored value
// never holds the secret and opens under no other account or purpose.
func TestTOTPSecretEncryptedAtRest(t *testing.T) {
	t.Parallel()
	m, clk := newModule(t)
	clk.Set(time.Unix(1_700_000_000, 0))
	ctx := context.Background()
	alice, _ := m.ResolveUID(ctx, 1000)
	_, _ = m.passwd(call(ctx, alice, &api.PasswdParams{Account: "alice", Password: "long enough password"}))
	res, err := m.totpBegin(call(ctx, alice, &api.Empty{}))
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := did.DecodeSecret(res.(api.TOTPBeginResult).Secret)
	stored := func() port.Account {
		a, err := m.ownAccount(&module.Call{Ctx: ctx, Caller: alice})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	check := func(what string, sealed []byte) {
		t.Helper()
		if sealed == nil || bytes.Contains(sealed, secret) || bytes.Contains(sealed, []byte(did.EncodeSecret(secret))) {
			t.Fatalf("%s stored in the clear or missing", what)
		}
		if got, err := m.Sealer.Open(port.Binding{Table: "identity_accounts", Row: "alice", Purpose: "totp"}, sealed); err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("%s does not open under its binding: %v", what, err)
		}
		for _, b := range []port.Binding{{Table: "identity_accounts", Row: "bob", Purpose: "totp"}, {Table: "identity_accounts", Row: "alice", Purpose: "EdDSA"}} {
			if _, err := m.Sealer.Open(b, sealed); err == nil {
				t.Fatalf("%s opens under %+v", what, b)
			}
		}
	}
	check("pending secret", stored().TOTPPending)
	if _, err := m.totpConfirm(call(ctx, alice, &api.TOTPCodeParams{Code: did.Code(secret, did.Step(clk.Now()))})); err != nil {
		t.Fatal(err)
	}
	check("bound secret", stored().TOTPSecret)
}

// countedPasswords counts the password checks.
type countedPasswords struct {
	plain
	hashed, verified int
}

func (c *countedPasswords) Hash(p string) (string, error) { c.hashed++; return c.plain.Hash(p) }

func (c *countedPasswords) Verify(h, p string) bool { c.verified++; return c.plain.Verify(h, p) }

// TestLoginFailureIndistinguishable: a wrong password, a wrong code, an
// unknown account and a locked one get the same error code and text,
// each after exactly one password check (a decoy hash for the unknown
// account), and only the audit reason tells them apart.
func TestLoginFailureIndistinguishable(t *testing.T) {
	t.Parallel()
	m, clk := newModule(t)
	clk.Set(time.Unix(1_700_000_000, 0))
	pws := &countedPasswords{}
	m.Passwords = pws
	ctx := context.Background()
	ctl := module.Caller{Via: ViaWeb}
	alice, _ := m.ResolveUID(ctx, 1000)
	bob, _ := m.ResolveUID(ctx, 1001)
	pw := "long enough password"
	_, _ = m.passwd(call(ctx, alice, &api.PasswdParams{Account: "alice", Password: pw}))
	_, _ = m.passwd(call(ctx, bob, &api.PasswdParams{Account: "bob", Password: pw}))
	res, err := m.totpBegin(call(ctx, alice, &api.Empty{}))
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := did.DecodeSecret(res.(api.TOTPBeginResult).Secret)
	if _, err := m.totpConfirm(call(ctx, alice, &api.TOTPCodeParams{Code: did.Code(secret, did.Step(clk.Now()))})); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	wrongCode := did.Code(secret, did.Step(clk.Now())+5)
	// from the very first login on, no login hashes (the decoy is made at
	// the start)
	hashed := pws.hashed
	for i := 0; i < 5; i++ {
		_, _ = m.login(call(ctx, ctl, &api.LoginParams{Account: "bob", Password: "wrong"}))
	}
	cases := []struct {
		name, reason string
		p            api.LoginParams
	}{
		{"wrong password", LoginBadPassword, api.LoginParams{Account: "alice", Password: "wrong", TOTP: wrongCode}},
		{"wrong code", LoginBadCode, api.LoginParams{Account: "alice", Password: pw, TOTP: wrongCode}},
		{"unknown account", LoginNoAccount, api.LoginParams{Account: "nobody", Password: pw}},
		{"malformed account", LoginNoAccount, api.LoginParams{Account: "Not A Name", Password: pw}},
		{"locked account", LoginLocked, api.LoginParams{Account: "bob", Password: pw}},
	}
	var first *api.Error
	for _, c := range cases {
		before := pws.verified
		_, err := m.login(call(ctx, ctl, &c.p))
		e := module.APIError(err)
		if first == nil {
			first = e
		}
		if e.Code != api.CodeDenied || e.Text.Key != first.Text.Key {
			t.Errorf("%s answered %+v, the others %+v", c.name, e, first)
		}
		if got := fault.ReasonOf(err); got != c.reason {
			t.Errorf("%s: audit reason %q, want %q", c.name, got, c.reason)
		}
		if n := pws.verified - before; n != 1 {
			t.Errorf("%s: %d password checks, want 1", c.name, n)
		}
	}
	// the decoy was made at the start: no login, the first included, hashes
	if pws.hashed != hashed {
		t.Errorf("logins hashed %d times", pws.hashed-hashed)
	}
}

func TestGroupsAndAttrs(t *testing.T) {
	t.Parallel()
	m, _ := newModule(t)
	ctx := context.Background()
	root := RootCaller()

	// Invalid names fail at entry with AIR-INVALID before hitting storage.
	for _, fn := range []func() error{
		func() error {
			_, err := m.groupCreate(call(ctx, root, &api.IdentityGroupCreateParams{Name: "BAD!"}))
			return err
		},
		func() error { _, err := m.groupDelete(call(ctx, root, &api.NameParams{Name: "BAD!"})); return err },
		func() error {
			_, err := m.groupMemberAdd(call(ctx, root, &api.IdentityGroupMemberParams{Group: "BAD!", Account: "bob"}))
			return err
		},
		func() error {
			_, err := m.groupMemberAdd(call(ctx, root, &api.IdentityGroupMemberParams{Group: "ops", Account: "BAD!"}))
			return err
		},
		func() error {
			_, err := m.groupMemberRemove(call(ctx, root, &api.IdentityGroupMemberParams{Group: "BAD!", Account: "bob"}))
			return err
		},
		func() error {
			_, err := m.groupMemberRemove(call(ctx, root, &api.IdentityGroupMemberParams{Group: "ops", Account: "BAD!"}))
			return err
		},
		func() error {
			_, err := m.attrSet(call(ctx, root, &api.AccountAttrSetParams{Name: "BAD!", Key: "team", Value: "sre"}))
			return err
		},
		func() error {
			_, err := m.attrList(call(ctx, root, &api.AccountAttrListParams{Name: "BAD!"}))
			return err
		},
	} {
		if e := module.APIError(fn()); e.Code != api.CodeInvalid {
			t.Fatalf("expected AIR-INVALID, got %+v", e)
		}
	}

	// Missing account & group return structured err.detail.identity.missing from adapter boundary.
	if e := module.APIError(func() error {
		_, err := m.attrList(call(ctx, root, &api.AccountAttrListParams{Name: "nobody"}))
		return err
	}()); e.Code != api.CodeNotFound || e.Text.Key != "err.detail.identity.missing" {
		t.Fatalf("attrList missing account = %+v", e)
	}
	if e := module.APIError(func() error {
		_, err := m.groupMemberAdd(call(ctx, root, &api.IdentityGroupMemberParams{Group: "nosuch", Account: "bob"}))
		return err
	}()); e.Code != api.CodeNotFound || e.Text.Key != "err.detail.identity.missing" {
		t.Fatalf("groupMemberAdd missing group = %+v", e)
	}
	if e := module.APIError(func() error {
		_, err := m.groupMemberRemove(call(ctx, root, &api.IdentityGroupMemberParams{Group: "nosuch", Account: "bob"}))
		return err
	}()); e.Code != api.CodeNotFound || e.Text.Key != "err.detail.identity.missing" {
		t.Fatalf("groupMemberRemove missing group = %+v", e)
	}

	// Happy path lifecycle with structured receipts and batch listing.
	out, err := m.groupCreate(call(ctx, root, &api.IdentityGroupCreateParams{Name: "ops", Note: "team"}))
	if err != nil || out.(api.OpResult).Text.Key != "result.identity.group_created" {
		t.Fatalf("groupCreate: %+v %v", out, err)
	}
	out, err = m.groupMemberAdd(call(ctx, root, &api.IdentityGroupMemberParams{Group: "ops", Account: "bob"}))
	if err != nil || out.(api.OpResult).Text.Key != "result.identity.group_member_added" {
		t.Fatalf("groupMemberAdd: %+v %v", out, err)
	}
	gl, err := m.groupList(call(ctx, root, &api.Empty{}))
	if err != nil {
		t.Fatal(err)
	}
	gs := gl.([]api.IdentityGroupInfo)
	if len(gs) != 1 || gs[0].Name != "ops" || len(gs[0].Members) != 1 || gs[0].Members[0] != "bob" {
		t.Fatalf("groupList = %+v", gs)
	}
	out, err = m.groupMemberRemove(call(ctx, root, &api.IdentityGroupMemberParams{Group: "ops", Account: "bob"}))
	if err != nil || out.(api.OpResult).Text.Key != "result.identity.group_member_removed" {
		t.Fatalf("groupMemberRemove: %+v %v", out, err)
	}
	if e := module.APIError(func() error {
		_, err := m.groupMemberRemove(call(ctx, root, &api.IdentityGroupMemberParams{Group: "ops", Account: "bob"}))
		return err
	}()); e.Code != api.CodeNotFound || e.Text.Key != "err.detail.identity.group_member_not_found" {
		t.Fatalf("groupMemberRemove non-member = %+v", e)
	}
	out, err = m.groupDelete(call(ctx, root, &api.NameParams{Name: "ops"}))
	if err != nil || out.(api.OpResult).Text.Key != "result.identity.group_deleted" {
		t.Fatalf("groupDelete: %+v %v", out, err)
	}

	out, err = m.attrSet(call(ctx, root, &api.AccountAttrSetParams{Name: "bob", Key: "team", Value: "sre"}))
	if err != nil || out.(api.OpResult).Text.Key != "result.identity.account_attr_set" {
		t.Fatalf("attrSet: %+v %v", out, err)
	}
	al, err := m.attrList(call(ctx, root, &api.AccountAttrListParams{Name: "bob"}))
	if err != nil {
		t.Fatal(err)
	}
	attrs := al.([]api.AccountAttr)
	if len(attrs) != 1 || attrs[0].Key != "team" || attrs[0].Text != "sre" {
		t.Fatalf("attrList = %+v", attrs)
	}
}
