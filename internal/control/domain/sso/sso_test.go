package sso

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func TestSignAndVerifyTicketOffline(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := int64(1700000000)
	tok, err := SignTicket(priv, "alice", []string{"devs", "ops"}, 5*time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyTicket(pub, tok, now+60)
	if err != nil {
		t.Fatalf("VerifyTicket: %v", err)
	}
	if got.Sub != "alice" || len(got.Groups) != 2 || got.Aud != TicketAudience {
		t.Fatalf("unexpected ticket: %+v", got)
	}
	if _, err := VerifyTicket(pub, tok, now+301); err == nil {
		t.Fatal("expected expired ticket error")
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := VerifyTicket(otherPub, tok, now+10); err == nil {
		t.Fatal("expected wrong-key rejection")
	}
}
