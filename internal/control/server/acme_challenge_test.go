package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The HTTP-01 route answers only a token of an order in progress, with no
// session and for any Host (the gateway forwards port 80 for the site's
// names); other methods, nested paths and unknown tokens get 404, and
// every other path still goes through the Host check.
func TestACMEChallengeRoute(t *testing.T) {
	s := &Server{AllowedHosts: []string{"ctl.example.org"}, Challenge: func(tok string) (string, bool) {
		if tok == "tok1" {
			return "tok1.thumb", true
		}
		return "", false
	}}
	do := func(method, path string) (int, string) {
		r := httptest.NewRequest(method, path, nil)
		r.Host = "web.example.org"
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, r)
		b, _ := io.ReadAll(rec.Body)
		return rec.Code, string(b)
	}
	if c, b := do("GET", ACMEChallengePrefix+"tok1"); c != http.StatusOK || strings.TrimSpace(b) != "tok1.thumb" {
		t.Fatalf("token in progress: %d %q", c, b)
	}
	for _, m := range [][2]string{{"GET", ACMEChallengePrefix + "tok2"}, {"GET", ACMEChallengePrefix}, {"GET", ACMEChallengePrefix + "tok1/x"}, {"POST", ACMEChallengePrefix + "tok1"}, {"DELETE", ACMEChallengePrefix + "tok1"}} {
		if c, b := do(m[0], m[1]); c != http.StatusNotFound || strings.Contains(b, "thumb") {
			t.Errorf("%s %s: %d %q", m[0], m[1], c, b)
		}
	}
	for _, p := range []string{"/api/session", "/.well-known/other", "/"} {
		if c, _ := do("GET", p); c == http.StatusOK || c == http.StatusNotFound {
			t.Errorf("%s with a foreign Host passed the host check: %d", p, c)
		}
	}
}
