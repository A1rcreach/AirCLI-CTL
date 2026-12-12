package identity

import (
	"context"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// A connection the remote CLI listener admitted is the remote-cli
// delegate, whatever uid stands for it: it can sign an account in (with
// the remote session lifetime) and present the token, nothing else; with
// no remote listener configured it is no delegate at all.
func TestRemoteCLI(t *testing.T) {
	m, _ := newModule(t)
	ctx := context.Background()
	s, err := m.Resolve(ctx, access.Peer{UID: 0, Link: access.RemoteCLI})
	if err != nil || s.User != access.RemoteCLI || s.Role != "" {
		t.Fatalf("remote peer: %+v %v", s, err)
	}
	if m.IsDelegate(s) {
		t.Fatal("remote CLI is a delegate without a remote listener")
	}
	if _, err := m.Resolve(ctx, access.Peer{UID: 1000, Link: "other"}); fault.KindOf(err) != fault.Denied {
		t.Fatalf("unknown link: %v", err)
	}
	m.Delegation.RemoteTTL = 2 * time.Hour
	if !m.IsDelegate(s) {
		t.Fatal("remote CLI is no delegate")
	}
	if _, err := m.passwd(named(ctx, "bob", &api.PasswdParams{User: "bob", Password: "a long remote password"})); err != nil {
		t.Fatal(err)
	}
	res, err := m.login(call(ctx, s, &api.LoginParams{User: "bob", Password: "a long remote password"}))
	if err != nil {
		t.Fatal(err)
	}
	lr := res.(api.LoginResult)
	if lr.ExpiresAt-m.Env.Now().Unix() != int64((2 * time.Hour).Seconds()) {
		t.Errorf("remote session lifetime %d", lr.ExpiresAt-m.Env.Now().Unix())
	}
	got, err := m.Represent(ctx, s, lr.Token, "cli-remote")
	if err != nil || got.User != "bob" || got.Delegate != access.RemoteCLI || got.Via != "cli-remote" {
		t.Fatalf("represent: %+v %v", got, err)
	}
}
