package platsign

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestSignVerify(t *testing.T) {
	pub, priv, err := Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("node-1\n1\n0\n0\n[]\n")
	sig, err := Sign(ed25519.PrivateKey(priv), msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(ed25519.PublicKey(pub), msg, sig); err != nil {
		t.Fatal(err)
	}
	if err := Verify(ed25519.PublicKey(pub), append(msg, 'x'), sig); err == nil {
		t.Fatal("expected fail")
	}
}
