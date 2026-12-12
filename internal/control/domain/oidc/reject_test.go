package oidc

import (
	"strings"
	"testing"
)

// TestRejectAlgMismatchAndNone: a token never picks its algorithm. An
// unsigned token (alg none), an HMAC token keyed with a public key, a
// header without alg and a header naming another algorithm than its kid's
// key are all refused, for each of the three algorithms.
func TestRejectAlgMismatchAndNone(t *testing.T) {
	for _, alg := range Algs {
		k := genKey(t, alg, "kid-"+string(alg))
		tok, err := Sign(k, claims)
		if err != nil {
			t.Fatal(err)
		}
		keys := map[string]PublicKey{k.ID: k.Public()}
		parts := strings.Split(tok, ".")
		head := func(a string) string {
			if a == "" {
				return "{\"typ\":\"JWT\",\"kid\":\"" + k.ID + "\"}"
			}
			return "{\"alg\":\"" + a + "\",\"typ\":\"JWT\",\"kid\":\"" + k.ID + "\"}"
		}
		forge := func(h, sig string) string { return b64.EncodeToString([]byte(h)) + "." + parts[1] + "." + sig }
		cases := map[string]string{
			"none, no signature":   forge(head("none"), ""),
			"none, kept signature": forge(head("none"), parts[2]),
			"HS256":                forge(head("HS256"), parts[2]),
			"no alg":               forge(head(""), parts[2]),
		}
		for _, other := range Algs {
			if other != alg {
				cases["header "+string(other)] = forge(head(string(other)), parts[2])
			}
		}
		for name, forged := range cases {
			if _, err := Verify(forged, keys, claims.Issuer, Audience, now); err == nil {
				t.Errorf("%s key: %s accepted", alg, name)
			}
		}
		if _, err := Verify(tok, keys, claims.Issuer, Audience, now); err != nil {
			t.Errorf("%s: the genuine token is refused: %v", alg, err)
		}
	}
	for _, a := range []string{"none", "HS256", "ES384", "PS256", "eddsa"} {
		if _, err := ParseAlg(a); err == nil {
			t.Errorf("algorithm %q accepted", a)
		}
	}
}
