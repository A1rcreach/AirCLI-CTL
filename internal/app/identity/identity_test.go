package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	acct "github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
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

func newModule(t *testing.T) *Module {
	t.Helper()
	dir := directory{
		users: map[string]acct.User{
			"root": {Name: "root", UID: 0}, "airctl-web": {Name: "airctl-web", UID: 900},
			"alice": {Name: "alice", UID: 1000}, "bob": {Name: "bob", UID: 1001}, "toor": {Name: "toor", UID: 0},
		},
		groups: map[string][]string{"alice": {"alice", "web-users"}, "bob": {"bob"}, "toor": {"web-users"}, "airctl-web": {"airctl-web"}},
	}
	return &Module{Directory: dir, Delegation: Delegation{User: "airctl-web", Group: "web-users"}}
}

func TestRepresent(t *testing.T) {
	m := newModule(t)
	ctx := context.Background()
	web, err := m.Resolve(ctx, access.Peer{UID: 900, PID: 7})
	if err != nil || !m.IsDelegate(web) {
		t.Fatalf("delegate %+v %v", web, err)
	}
	s, err := m.Represent(ctx, web, "alice", "web")
	if err != nil || s.User != "alice" || s.Delegate != "airctl-web" || s.Via != "web" || s.PID != 7 {
		t.Fatalf("alice: %+v %v", s, err)
	}
	alice, _ := m.Resolve(ctx, access.Peer{UID: 1000})
	for _, c := range []struct {
		name     string
		delegate access.Subject
		as, via  string
		kind     fault.Kind
	}{
		{"not the delegate account", alice, "bob", "web", fault.Denied},
		{"outside the delegation group", web, "bob", "web", fault.Denied},
		{"uid 0", web, "toor", "web", fault.Denied},
		{"unknown user", web, "mallory", "web", fault.Denied},
		{"no channel", web, "alice", "", fault.Invalid},
	} {
		if _, err := m.Represent(ctx, c.delegate, c.as, c.via); fault.KindOf(err) != c.kind {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	m.Delegation = Delegation{}
	if _, err := m.Represent(ctx, web, "alice", "web"); !errors.Is(err, fault.Denied) && fault.KindOf(err) != fault.Denied {
		t.Errorf("delegation off: %v", err)
	}
}
