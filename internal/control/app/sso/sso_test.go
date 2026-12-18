package sso

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dsso "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/sso"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

type fakePasswords struct{}

func (fakePasswords) Hash(pw string) (string, error) { return "hash:" + pw, nil }
func (fakePasswords) Verify(hash, pw string) bool    { return hash == "hash:"+pw }

type fakeSealer struct{}

func (fakeSealer) Seal(_ port.Binding, p []byte) ([]byte, error) {
	return append([]byte(nil), p...), nil
}
func (fakeSealer) Open(_ port.Binding, s []byte) ([]byte, error) {
	return append([]byte(nil), s...), nil
}

type memSSORepo struct {
	mu       sync.Mutex
	accounts map[string]dsso.Account
	sessions map[string]dsso.Session
	pub      []byte
	priv     []byte
}

func newMemSSORepo() *memSSORepo {
	return &memSSORepo{
		accounts: map[string]dsso.Account{},
		sessions: map[string]dsso.Session{},
	}
}

func (r *memSSORepo) Read(_ context.Context, fn func(Repo) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return fn(r)
}
func (r *memSSORepo) Write(_ context.Context, fn func(Repo) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return fn(r)
}
func (r *memSSORepo) SSOAccountGet(u string) (dsso.Account, bool, error) {
	a, ok := r.accounts[u]
	return a, ok, nil
}
func (r *memSSORepo) SSOAccountPut(a dsso.Account) error { r.accounts[a.Username] = a; return nil }
func (r *memSSORepo) SSOAccountList() ([]dsso.Account, error) {
	out := make([]dsso.Account, 0, len(r.accounts))
	for _, a := range r.accounts {
		out = append(out, a)
	}
	return out, nil
}
func (r *memSSORepo) SSOAccountDelete(u string) error { delete(r.accounts, u); return nil }
func (r *memSSORepo) SSOSessionGet(h string) (dsso.Session, bool, error) {
	s, ok := r.sessions[h]
	return s, ok, nil
}
func (r *memSSORepo) SSOSessionPut(s dsso.Session) error { r.sessions[s.IDHash] = s; return nil }
func (r *memSSORepo) SSOSessionDelete(h string) error    { delete(r.sessions, h); return nil }
func (r *memSSORepo) SSOSessionSweep(now int64) (int64, error) {
	var n int64
	for k, s := range r.sessions {
		if s.ExpiresAt <= now {
			delete(r.sessions, k)
			n++
		}
	}
	return n, nil
}
func (r *memSSORepo) SSOKeyGet() ([]byte, []byte, bool, error) {
	return r.pub, r.priv, len(r.pub) > 0, nil
}
func (r *memSSORepo) SSOKeyPut(pub, priv []byte) error {
	r.pub = append([]byte(nil), pub...)
	r.priv = append([]byte(nil), priv...)
	return nil
}

func TestSSOLoginTicketAndForwardAuthIsolation(t *testing.T) {
	clk := fixedClock{t: time.Unix(1700000000, 0)}
	idgen := ids.Random{Clock: clk}
	m := &Module{
		Env:       module.Env{Clock: clk, IDs: idgen},
		Store:     newMemSSORepo(),
		Passwords: fakePasswords{},
		Sealer:    fakeSealer{},
	}

	ctx := context.Background()
	if _, err := m.CreateAccount(ctx, "bizuser", "Biz User", "biz@example.com", "correct-horse-battery", []string{"engineering"}); err != nil {
		t.Fatal(err)
	}
	tok, acct, err := m.Login(ctx, "bizuser", "correct-horse-battery")
	if err != nil || tok == "" || acct.Username != "bizuser" {
		t.Fatalf("Login: %v", err)
	}
	ticket, err := m.IssueTicket(ctx, tok)
	if err != nil || ticket == "" {
		t.Fatalf("IssueTicket: %v", err)
	}
	verified, err := m.VerifyForwardAuth(ctx, "", ticket, []string{"engineering"})
	if err != nil || verified.Sub != "bizuser" {
		t.Fatalf("VerifyForwardAuth: %+v %v", verified, err)
	}
	if _, err := m.VerifyForwardAuth(ctx, "", ticket, []string{"finance"}); err == nil {
		t.Fatal("expected group denial for finance")
	}
	if err := m.Logout(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Authenticate(ctx, tok); err == nil {
		t.Fatal("expected logged-out session failure")
	}
}
