package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

type errAccountRepo struct {
	Repo
	accountErr error
	putCalled  bool
}

func (r *errAccountRepo) Read(_ context.Context, fn func(Repo) error) error  { return fn(r) }
func (r *errAccountRepo) Write(_ context.Context, fn func(Repo) error) error { return fn(r) }
func (r *errAccountRepo) Account(string) (port.Account, bool, error) {
	return port.Account{}, false, r.accountErr
}
func (r *errAccountRepo) PutAccount(port.Account) error {
	r.putCalled = true
	return nil
}

func TestAccountCreateDoesNotFoldStorageError(t *testing.T) {
	t.Parallel()
	dbErr := errors.New("sqlite read error")
	repo := &errAccountRepo{accountErr: dbErr}
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	m := &Module{
		Env:   module.Env{Clock: clk},
		Store: repo,
	}
	_, err := m.accountCreate(module.TypedCall[api.AccountCreateParams]{
		Call:   &module.Call{Ctx: context.Background()},
		Params: &api.AccountCreateParams{Name: "alice"},
	})
	if !errors.Is(err, dbErr) {
		t.Fatalf("expected storage error %v, got %v", dbErr, err)
	}
	if repo.putCalled {
		t.Fatal("PutAccount must not be called when Account read fails")
	}
}
