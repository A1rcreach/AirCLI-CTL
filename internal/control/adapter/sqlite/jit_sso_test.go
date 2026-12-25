package sqlite

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/jit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/sso"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func TestJITGrantPersistenceAndExpiryQuery(t *testing.T) {
	t.Parallel()
	s := fresh(t)
	ctx := context.Background()

	g1 := jit.Grant{
		ID: "jit-1", NodeID: "node-a", Account: "alice", HostUser: "ops",
		Reason: "incident", State: jit.StateActive, TTLSeconds: 300,
		GrantedAt: 1000, ExpiresAt: 1300, SessionID: "sess-a",
	}
	g2 := jit.Grant{
		ID: "jit-2", NodeID: "node-b", Account: "bob", HostUser: "ops",
		Reason: "deploy", State: jit.StateActive, TTLSeconds: 600,
		GrantedAt: 1100, ExpiresAt: 1700, SessionID: "sess-b",
	}
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.JITGrantPut(g1); err != nil {
			return err
		}
		return tx.JITGrantPut(g2)
	}); err != nil {
		t.Fatal(err)
	}

	var got jit.Grant
	var ok bool
	var listA, needs []jit.Grant
	if err := s.Read(ctx, func(tx port.Tx) error {
		var err error
		got, ok, err = tx.JITGrantGet("jit-1")
		if err != nil {
			return err
		}
		listA, err = tx.JITGrantList("node-a")
		if err != nil {
			return err
		}
		needs, err = tx.JITGrantNeedsReconcile(1400)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !ok || got.Account != "alice" || got.SessionID != "sess-a" || len(listA) != 1 || listA[0].ID != "jit-1" {
		t.Fatalf("get/list mismatch: ok=%v got=%+v listA=%+v", ok, got, listA)
	}
	if len(needs) != 1 || needs[0].ID != "jit-1" {
		t.Fatalf("needs reconcile at 1400: %+v", needs)
	}

	g1.State = jit.StateRevoked
	g1.RevokedAt = 1250
	if err := s.Write(ctx, func(tx port.Tx) error { return tx.JITGrantPut(g1) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Read(ctx, func(tx port.Tx) error {
		var err error
		needs, err = tx.JITGrantNeedsReconcile(1400)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(needs) != 0 {
		t.Fatalf("revoked grant still returned as needing reconcile: %+v", needs)
	}
}

func TestSSOAccountAndSessionCascade(t *testing.T) {
	t.Parallel()
	s := fresh(t)
	ctx := context.Background()

	acct := sso.Account{
		Username: "sso-user", DisplayName: "SSO User", Email: "sso@example",
		Groups: []string{"devs", "ops"}, PasswordHash: "hash1",
		CreatedAt: 100, UpdatedAt: 100,
	}
	sess := sso.Session{
		IDHash: "sess-hash-1", Username: "sso-user",
		Groups: []string{"devs", "ops"}, ExpiresAt: 500, CreatedAt: 100,
	}
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.SSOAccountPut(acct); err != nil {
			return err
		}
		return tx.SSOSessionPut(sess)
	}); err != nil {
		t.Fatal(err)
	}

	if err := s.Read(ctx, func(tx port.Tx) error {
		gotAcct, ok, err := tx.SSOAccountGet("sso-user")
		if err != nil || !ok || len(gotAcct.Groups) != 2 {
			t.Fatalf("SSOAccountGet: ok=%v got=%+v err=%v", ok, gotAcct, err)
		}
		gotSess, ok, err := tx.SSOSessionGet("sess-hash-1")
		if err != nil || !ok || gotSess.Username != "sso-user" {
			t.Fatalf("SSOSessionGet: ok=%v got=%+v err=%v", ok, gotSess, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Deleting the SSO account must cascade delete its SSO sessions.
	if err := s.Write(ctx, func(tx port.Tx) error { return tx.SSOAccountDelete("sso-user") }); err != nil {
		t.Fatal(err)
	}
	if err := s.Read(ctx, func(tx port.Tx) error {
		if _, ok, err := tx.SSOSessionGet("sess-hash-1"); err != nil || ok {
			t.Fatalf("session survived account delete: ok=%v err=%v", ok, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
