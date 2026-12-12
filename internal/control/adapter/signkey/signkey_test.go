package signkey

import (
	"crypto/rsa"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/oidc"
)

func TestGenerate(t *testing.T) {
	g := Generator{}
	for _, alg := range oidc.Algs {
		s, err := g.Generate(alg)
		if err != nil {
			t.Fatal(alg, err)
		}
		if _, err := oidc.NewKey("k", alg, s); err != nil {
			t.Errorf("%s: %v", alg, err)
		}
		if r, ok := s.(*rsa.PrivateKey); ok && r.N.BitLen() != oidc.RSABits {
			t.Errorf("RSA key of %d bits", r.N.BitLen())
		}
	}
	if _, err := g.Generate("HS256"); err == nil {
		t.Error("unsupported algorithm accepted")
	}
}
