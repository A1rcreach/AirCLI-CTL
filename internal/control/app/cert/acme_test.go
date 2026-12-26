package cert

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

type fakeACMERepo struct {
	Repo
	mu          sync.Mutex
	accounts    map[string]port.ACMEAccount
	putOrder    []string
	failPutWhen func(a port.ACMEAccount) error
	deleted     []string
}

func (r *fakeACMERepo) Read(_ context.Context, fn func(Repo) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return fn(r)
}
func (r *fakeACMERepo) Write(_ context.Context, fn func(Repo) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return fn(r)
}
func (r *fakeACMERepo) GetACMEAccount(dir string) (port.ACMEAccount, error) {
	if a, ok := r.accounts[dir]; ok {
		return a, nil
	}
	return port.ACMEAccount{}, fault.User(fault.NotFound, "err.detail.host.no_acme_account_for", nil, "not found")
}
func (r *fakeACMERepo) PutACMEAccount(a port.ACMEAccount) error {
	r.putOrder = append(r.putOrder, a.KID)
	if r.failPutWhen != nil {
		if err := r.failPutWhen(a); err != nil {
			return err
		}
	}
	if r.accounts == nil {
		r.accounts = map[string]port.ACMEAccount{}
	}
	r.accounts[a.Directory] = a
	return nil
}
func (r *fakeACMERepo) DeleteACMEAccount(dir string) error {
	r.deleted = append(r.deleted, dir)
	delete(r.accounts, dir)
	return nil
}

type noopSealer struct{}

func (noopSealer) Seal(_ port.Binding, plain []byte) ([]byte, error) {
	cp := make([]byte, len(plain))
	copy(cp, plain)
	return cp, nil
}
func (noopSealer) Open(_ port.Binding, sealed []byte) ([]byte, error) {
	cp := make([]byte, len(sealed))
	copy(cp, sealed)
	return cp, nil
}

type fakeACMEClient struct {
	mu          sync.Mutex
	registered  []*ecdsa.PublicKey
	kid         string
	registerErr error
	onRegister  func()
}

func (c *fakeACMEClient) Register(_ context.Context, _ string, key crypto.Signer, _ []string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.onRegister != nil {
		c.onRegister()
	}
	if ek, ok := key.(*ecdsa.PrivateKey); ok {
		c.registered = append(c.registered, &ek.PublicKey)
	}
	if c.registerErr != nil {
		return "", c.registerErr
	}
	return c.kid, nil
}
func (c *fakeACMEClient) Issue(context.Context, string, crypto.Signer, string, []string, []byte, port.ACMEResponder) (string, error) {
	return "", nil
}

func TestACMEAccountCeremonyIntentBackfillFailureAndReentrantRecovery(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	dir := "https://acme.example/directory"
	backfillErr := errors.New("db commit failed during backfill")
	repo := &fakeACMERepo{
		failPutWhen: func(a port.ACMEAccount) error {
			if !strings.HasPrefix(a.KID, acmePendingPrefix) {
				return backfillErr
			}
			return nil
		},
	}
	sawPendingBeforeRegister := false
	client := &fakeACMEClient{
		kid: "https://acme.example/acct/42",
		onRegister: func() {
			repo.mu.Lock()
			defer repo.mu.Unlock()
			if a, ok := repo.accounts[dir]; ok && strings.HasPrefix(a.KID, acmePendingPrefix) {
				sawPendingBeforeRegister = true
			}
		},
	}
	m := &Module{
		Env:   module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store: repo,
		ACME: ACME{
			Client:    client,
			Directory: dir,
			Contact:   []string{"mailto:ops@example.com"},
			Sealer:    noopSealer{},
		},
	}

	call := &module.Call{Ctx: context.Background()}
	// First attempt: intent written before Register, Register succeeds, local backfill fails.
	if _, _, err := m.account(call); !errors.Is(err, backfillErr) {
		t.Fatalf("first attempt err=%v, want %v", err, backfillErr)
	}
	if !sawPendingBeforeRegister {
		t.Fatal("pending intent was not persisted before remote ACME Register")
	}
	if a, ok := repo.accounts[dir]; !ok || !strings.HasPrefix(a.KID, acmePendingPrefix) {
		t.Fatalf("pending intent must be preserved after backfill failure, got %+v (ok=%v)", a, ok)
	}

	// Second attempt (re-entry): backfill succeeds and MUST reuse the exact same key.
	repo.failPutWhen = nil
	k2, acct2, err := m.account(call)
	if err != nil {
		t.Fatalf("re-entrant recovery failed: %v", err)
	}
	if acct2.KID != "https://acme.example/acct/42" {
		t.Fatalf("recovered KID=%q, want https://acme.example/acct/42", acct2.KID)
	}
	if len(client.registered) != 2 || !client.registered[0].Equal(client.registered[1]) || !client.registered[0].Equal(&k2.PublicKey) {
		t.Fatal("re-entry generated a new key instead of reusing the pending intent's key")
	}

	// Third attempt: uses confirmed account directly without calling Register again.
	if _, _, err := m.account(call); err != nil {
		t.Fatalf("third attempt: %v", err)
	}
	if len(client.registered) != 2 {
		t.Fatalf("expected 2 total Register calls, got %d", len(client.registered))
	}
}

func TestACMEAccountCeremonyKeepsPendingOnTransientRegisterFailure(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	dir := "https://acme.example/directory"
	repo := &fakeACMERepo{}
	client := &fakeACMEClient{registerErr: errors.New("i/o timeout")}
	m := &Module{
		Env:   module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store: repo,
		ACME: ACME{
			Client:    client,
			Directory: dir,
			Sealer:    noopSealer{},
		},
	}

	if _, _, err := m.account(&module.Call{Ctx: context.Background()}); fault.KindOf(err) != fault.CommandFailed {
		t.Fatalf("register failure err=%v, want CommandFailed", err)
	}
	if len(repo.deleted) != 0 {
		t.Fatalf("transient failure must keep pending intent, deleted=%v", repo.deleted)
	}
	if _, exists := repo.accounts[dir]; !exists {
		t.Fatal("pending intent must remain after transient register failure")
	}
}

func TestACMEAccountCeremonyDeletesPendingOnPermanentRegisterFailure(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	dir := "https://acme.example/directory"
	repo := &fakeACMERepo{}
	client := &fakeACMEClient{registerErr: errors.New("acme: unauthorized 403 forbidden")}
	m := &Module{
		Env:   module.Env{Clock: clk, IDs: ids.Random{Clock: clk}},
		Store: repo,
		ACME: ACME{
			Client:    client,
			Directory: dir,
			Sealer:    noopSealer{},
		},
	}

	if _, _, err := m.account(&module.Call{Ctx: context.Background()}); fault.KindOf(err) != fault.CommandFailed {
		t.Fatalf("register failure err=%v, want CommandFailed", err)
	}
	if len(repo.deleted) != 1 || repo.deleted[0] != dir {
		t.Fatalf("permanent refusal must delete pending intent, deleted=%v", repo.deleted)
	}
}
