package masterkey

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// A record round-trips; another key, a tampered record, a missing,
// short or long key all fail.
func TestSealAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	raw := bytes.Repeat([]byte{7}, Size)
	if err := os.WriteFile(filepath.Join(dir, cred), raw, 0o400); err != nil {
		t.Fatal(err)
	}
	k, err := Load(dir, cred, tokens{})
	if err != nil {
		t.Fatal(err)
	}
	b := port.Binding{Table: "sso_oidc_keys", Row: "k1", Purpose: "EdDSA"}
	s, err := k.Seal(b, []byte("seed"))
	if err != nil || bytes.Contains(s, []byte("seed")) {
		t.Fatalf("sealed %v", err)
	}
	if p, err := k.Open(b, s); err != nil || string(p) != "seed" {
		t.Fatalf("open %v", err)
	}
	s[len(s)-1] ^= 1
	if _, err := k.Open(b, s); err == nil {
		t.Fatal("tampered record opened")
	}
	other, _ := New(bytes.Repeat([]byte{8}, Size), tokens{})
	s2, _ := k.Seal(b, []byte("x"))
	if _, err := other.Open(b, s2); err == nil {
		t.Fatal("record opened under another key")
	}
	if _, err := Load("", cred, tokens{}); err == nil {
		t.Fatal("no credentials directory accepted")
	}
	if _, err := Load(t.TempDir(), cred, tokens{}); err == nil {
		t.Fatal("missing key accepted")
	}
	if _, err := New(raw[:16], tokens{}); err == nil {
		t.Fatal("short key accepted")
	}
	long := t.TempDir()
	if err := os.WriteFile(filepath.Join(long, cred), append(raw, 1), 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(long, cred, tokens{}); err == nil {
		t.Fatal("long key accepted")
	}
}

// TestSealedRowBoundToKey: a sealed record opens only at the row it was
// sealed for: another row, table or purpose (an OIDC key's algorithm, a
// TOTP secret) refuses it, so copying ciphertext between rows gains
// nothing.
func TestSealedRowBoundToKey(t *testing.T) {
	k, _ := New(bytes.Repeat([]byte{9}, Size), tokens{})
	b := port.Binding{Table: "sso_oidc_keys", Row: "k1", Purpose: "EdDSA"}
	s, err := k.Seal(b, []byte("private key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, moved := range []port.Binding{
		{Table: "sso_oidc_keys", Row: "k2", Purpose: "EdDSA"},
		{Table: "sso_oidc_keys", Row: "k1", Purpose: "RS256"},
		{Table: "identity_accounts", Row: "k1", Purpose: "EdDSA"},
		{Table: "identity_accounts", Row: "alice", Purpose: "totp"},
		{Table: "sso_oidc_keysk1", Row: "", Purpose: "EdDSA"}, // no ambiguity in the encoding
	} {
		if _, err := k.Open(moved, s); err == nil {
			t.Errorf("record of %+v opened as %+v", b, moved)
		}
	}
	if p, err := k.Open(b, s); err != nil || string(p) != "private key" {
		t.Fatalf("own row: %v", err)
	}
}

const cred = "ctl-master"

type tokens struct{}

func (tokens) New() string         { return "id" }
func (tokens) Token() string       { return "000102030405060708090a0b0c0d0e0f" }
func (tokens) Secret(n int) []byte { return make([]byte, n) }

// TestKeyIDDerived: the ID is derived with HKDF and a fixed label: stable
// for a key, different between keys, and neither the key nor a prefix of
// its sha256.
func TestKeyIDDerived(t *testing.T) {
	raw := bytes.Repeat([]byte{3}, Size)
	a, _ := New(raw, tokens{})
	again, _ := New(raw, tokens{})
	b, _ := New(bytes.Repeat([]byte{4}, Size), tokens{})
	sum := sha256.Sum256(raw)
	if a.ID() != again.ID() || a.ID() == b.ID() || len(a.ID()) != 32 {
		t.Fatalf("ids %s %s %s", a.ID(), again.ID(), b.ID())
	}
	if strings.HasPrefix(hex.EncodeToString(sum[:]), a.ID()[:8]) || strings.Contains(hex.EncodeToString(raw), a.ID()[:8]) {
		t.Fatal("the ID reveals the key")
	}
}

func TestSealAndOpenRejectEmptyBinding(t *testing.T) {
	k, err := New(bytes.Repeat([]byte{5}, Size), tokens{})
	if err != nil {
		t.Fatal(err)
	}
	valid := port.Binding{Table: "sso_oidc_keys", Row: "k1", Purpose: "EdDSA"}
	sealed, err := k.Seal(valid, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []port.Binding{
		{},
		{Table: "", Row: "k1", Purpose: "EdDSA"},
		{Table: "sso_oidc_keys", Row: "k1", Purpose: ""},
	} {
		if _, err := k.Seal(bad, []byte("secret")); err == nil {
			t.Errorf("Seal accepted invalid binding %+v", bad)
		}
		if _, err := k.Open(bad, sealed); err == nil {
			t.Errorf("Open accepted invalid binding %+v", bad)
		}
	}
}
