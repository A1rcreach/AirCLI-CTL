package oidc

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func TestPKCEAndRules(t *testing.T) {
	v := strings.Repeat("a", 43)
	sum := sha256.Sum256([]byte(v))
	ch := base64.RawURLEncoding.EncodeToString(sum[:])
	if !VerifyPKCE(ch, v) || VerifyPKCE(ch, v+"b") || VerifyPKCE(ch, "short") {
		t.Error("pkce")
	}
	for uri, ok := range map[string]bool{"https://a.example/cb": true, "http://127.0.0.1:8080/cb": true, "http://a.example/cb": false, "https://a.example/cb#x": false, "/cb": false} {
		if (RedirectURI(uri) == nil) != ok {
			t.Errorf("redirect %s", uri)
		}
	}
	if Issuer("https://ctl.example") != nil || Issuer("https://ctl.example/") == nil || Issuer("http://ctl.example") == nil {
		t.Error("issuer")
	}
	if ClientID("komari-probe") != nil || ClientID("Bad") == nil {
		t.Error("client id")
	}
}
