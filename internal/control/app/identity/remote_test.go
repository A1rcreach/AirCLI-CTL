package identity

import (
	"context"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// The remote CLI entry signs an account in with the remote session
// lifetime and presents the token; with no remote listener configured
// (no remote lifetime) it signs nobody in.
func TestRemoteCLI(t *testing.T) {
	t.Parallel()
	m, _ := newModule(t)
	ctx := context.Background()
	remote := module.Caller{Delegate: did.RemoteCLI, Via: ViaRemote}
	if _, err := m.passwd(named(ctx, "bob", &api.PasswdParams{Account: "bob", Password: "a long remote password"})); err != nil {
		t.Fatal(err)
	}
	if _, err := m.login(call(ctx, remote, &api.LoginParams{Account: "bob", Password: "a long remote password"})); fault.KindOf(err) != fault.Denied {
		t.Fatalf("remote login without a remote listener: %v", err)
	}
	m.Sessions.RemoteTTL = 2 * time.Hour
	res, err := m.login(call(ctx, remote, &api.LoginParams{Account: "bob", Password: "a long remote password"}))
	if err != nil {
		t.Fatal(err)
	}
	lr := res.(api.LoginResult)
	if lr.ExpiresAt-m.Env.Now().Unix() != int64((2 * time.Hour).Seconds()) {
		t.Errorf("remote session lifetime %d", lr.ExpiresAt-m.Env.Now().Unix())
	}
	got, err := m.Bearer(ctx, lr.Token, did.RemoteCLI, ViaRemote)
	if err != nil || got.User != "bob" || got.Delegate != did.RemoteCLI || got.Via != ViaRemote {
		t.Fatalf("bearer: %+v %v", got, err)
	}
}
