package identity

import (
	"context"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	acct "github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakes"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

// directory is a fixed account database.
type directory struct {
	port.Directory
	users  map[string]acct.User
	groups map[string][]string
}

func (d directory) User(name string) (acct.User, error) {
	if u, ok := d.users[name]; ok {
		return u, nil
	}
	return acct.User{}, fault.New(fault.NotFound, "no user")
}

func (d directory) UserByUID(uid uint32) (acct.User, error) {
	for _, u := range d.users {
		if u.UID == uid {
			return u, nil
		}
	}
	return acct.User{}, fault.New(fault.NotFound, "no uid")
}

func (d directory) GroupsOf(name string) ([]string, error) { return d.groups[name], nil }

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

func newModule(t *testing.T) (*Module, *fakes.Clock) {
	t.Helper()
	sh := "/bin/bash"
	dir := directory{
		users: map[string]acct.User{
			"root": {Name: "root", UID: 0, Shell: sh}, "airctl-ctl": {Name: "airctl-ctl", UID: 900, Shell: "/usr/sbin/nologin"},
			"alice": {Name: "alice", UID: 1000, Shell: sh}, "bob": {Name: "bob", UID: 1001, Shell: sh},
			"toor": {Name: "toor", UID: 0, Shell: sh}, "svc": {Name: "svc", UID: 998, Shell: sh},
			"carol": {Name: "carol", UID: 1002, Shell: "/usr/sbin/nologin"},
		},
		groups: map[string][]string{"alice": {"alice", "ops"}, "bob": {"bob"}, "toor": {"ops"}, "svc": {"ops"}, "carol": {"ops"}},
	}
	clk := &fakes.Clock{}
	return &Module{Env: module.Env{Clock: clk, IDs: &fakes.IDs{}}, Store: store{teststore.New(t)}, Directory: dir, Passwords: plain{},
		Delegation: Delegation{User: "airctl-ctl", Group: "ops", TTL: time.Hour}}, clk
}

func call(ctx context.Context, s access.Subject, params any) *module.Call {
	return &module.Call{Ctx: ctx, Subject: s, Params: params}
}

// Sign-in issues a token bound to the user and an expiry; only the CTL
// service may sign in; only ops-group humans can be delegated.
func TestLoginAndRepresent(t *testing.T) {
	m, clk := newModule(t)
	ctx := context.Background()
	ctl, _ := m.Resolve(ctx, access.Peer{UID: 900, PID: 7})
	alice, _ := m.Resolve(ctx, access.Peer{UID: 1000})
	for _, u := range []string{"alice", "bob", "svc", "carol"} {
		if _, err := m.passwd(call(ctx, alice, &api.PasswdParams{User: u, Password: "long enough password"})); err != nil && u != "svc" {
			t.Fatalf("passwd %s: %v", u, err)
		}
	}
	if _, err := m.login(call(ctx, alice, &api.LoginParams{User: "alice", Password: "long enough password"})); fault.KindOf(err) != fault.Denied {
		t.Fatalf("login from a user connection: %v", err)
	}
	for _, c := range []struct{ user, pw string }{{"alice", "wrong"}, {"bob", "long enough password"}, {"toor", "x"}, {"svc", "x"}, {"carol", "long enough password"}, {"mallory", "x"}} {
		if _, err := m.login(call(ctx, ctl, &api.LoginParams{User: c.user, Password: c.pw})); fault.KindOf(err) != fault.Denied {
			t.Errorf("login %s: %v", c.user, err)
		}
	}
	res, err := m.login(call(ctx, ctl, &api.LoginParams{User: "alice", Password: "long enough password"}))
	if err != nil {
		t.Fatal(err)
	}
	lr := res.(api.LoginResult)
	s, err := m.Represent(ctx, ctl, lr.Token, "web")
	if err != nil || s.User != "alice" || s.Delegate != "airctl-ctl" || s.Via != "web" || s.PID != 7 {
		t.Fatalf("represent: %+v %v", s, err)
	}
	if _, err := m.Represent(ctx, alice, lr.Token, "web"); fault.KindOf(err) != fault.Denied {
		t.Errorf("token from a user connection: %v", err)
	}
	if _, err := m.Represent(ctx, ctl, "forged", "web"); fault.KindOf(err) != fault.Denied {
		t.Errorf("forged token: %v", err)
	}
	clk.Advance(2 * time.Hour)
	if _, err := m.Represent(ctx, ctl, lr.Token, "web"); fault.KindOf(err) != fault.Denied {
		t.Errorf("expired token: %v", err)
	}
}

// Deleting or disabling a host account revokes its sessions at once.
func TestAccountEventsRevokeSessions(t *testing.T) {
	for _, kind := range []event.Kind{"user.deleted", event.Kind(api.OpUserDisable)} {
		m, _ := newModule(t)
		ctx := context.Background()
		ctl, _ := m.Resolve(ctx, access.Peer{UID: 900})
		alice, _ := m.Resolve(ctx, access.Peer{UID: 1000})
		_, _ = m.passwd(call(ctx, alice, &api.PasswdParams{User: "alice", Password: "long enough password"}))
		res, err := m.login(call(ctx, ctl, &api.LoginParams{User: "alice", Password: "long enough password"}))
		if err != nil {
			t.Fatal(err)
		}
		m.On(ctx, event.Event{Kind: kind, Subject: "alice"})
		if _, err := m.Represent(ctx, ctl, res.(api.LoginResult).Token, "web"); fault.KindOf(err) != fault.Denied {
			t.Errorf("%s: session survived: %v", kind, err)
		}
	}
}
