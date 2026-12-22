//go:build harness

package acceptance

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/contract"
)

// W-CONSOLE: the deployed control service serves the console: page paths a
// browser asks for get the console page (either the embedded AirCLI-Web
// build or the built-in placeholder when assets are not synced), and the API
// beside it answers as before.
func TestW_Console(t *testing.T) {
	get := func(path, accept, cookie string) (int, http.Header, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, "http://"+ctlHTTPAddr+path, nil)
		req.Host = "ctl.test"
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: "airctl_session", Value: cookie})
			req.Header.Set("X-AirCreach-Contract", contract.Fingerprint)
		}
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(b)
	}
	for _, path := range []string{"/", "/hosts/local/services/x"} {
		st, h, body := get(path, "text/html,*/*;q=0.8", "")
		hasPage := strings.Contains(body, "tools/websync") || strings.Contains(body, `id="root"`)
		if st != http.StatusOK || !hasPage || h.Get("Cache-Control") != "no-store" || !strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self'") {
			t.Fatalf("GET %s: %d %v %s", path, st, h, body)
		}
	}
	if st, _, _ := get("/hosts/local/services/x", "application/json", ""); st != http.StatusNotFound {
		t.Fatalf("a non-page request fell back: %d", st)
	}
	if st, _, _ := get("/assets/none.js", "text/html", ""); st != http.StatusNotFound {
		t.Fatalf("a missing asset fell back: %d", st)
	}
	const pw = "a long console password"
	ok(t, "root", "identity", "account", "create", "webusr", "--role", "member", "--yes")
	if r := asIn("root", pw+"\n", "identity", "passwd", "webusr", "--from-stdin"); r.Code != 0 {
		t.Fatalf("passwd: %s", r.Err)
	}
	tok := ctlSession(t, "webusr", pw)
	if st, _, body := get("/api/session", "", tok); st != http.StatusOK || !strings.Contains(body, `"account":"webusr"`) {
		t.Fatalf("/api/session: %d %s", st, body)
	}
	ok(t, "root", "identity", "account", "delete", "webusr", "--yes")
}
