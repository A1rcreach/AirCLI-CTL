package server

import (
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
)

// The console's static rules: page paths a browser asks for get the
// console page (no-store, the page's CSP); the build's files are served
// as they are (/assets/ cached for good); /api/, /assets/ and
// /plugin-assets/ never fall back; nothing else answers.
func TestStaticRules(t *testing.T) {
	s, _ := newServer()
	s.Site = fstest.MapFS{
		"index.html":           {Data: []byte("<!doctype html><title>console</title>")},
		"favicon.ico":          {Data: []byte("icon")},
		"assets/app-1a2b3c.js": {Data: []byte("console.log(1)")},
		"assets/dir/x.css":     {Data: []byte("body{}")},
	}
	const html = "text/html,application/xhtml+xml,*/*;q=0.8"
	cases := []struct {
		method, path, accept string
		code                 int
		body, cache          string
	}{
		{"GET", "/", html, 200, "console", "no-store"},
		{"GET", "/", "", 200, "console", "no-store"},
		{"GET", "/hosts/local/services/x", html, 200, "console", "no-store"},
		{"GET", "/settings/ui?tab=1", html, 200, "console", "no-store"},
		{"GET", "/index.html", "", 200, "console", "no-store"},
		{"HEAD", "/hosts/local/services/x", html, 200, "", "no-store"},
		{"GET", "/hosts/local/services/x", "application/json", 404, "err.detail.not_found", "no-store"},
		{"GET", "/hosts/local/services/x", "", 404, "err.detail.not_found", "no-store"},
		{"GET", "/assets/app-1a2b3c.js", "*/*", 200, "console.log(1)", "public, max-age=31536000, immutable"},
		{"HEAD", "/assets/app-1a2b3c.js", "*/*", 200, "", "public, max-age=31536000, immutable"},
		{"GET", "/assets/dir/x.css", html, 200, "body{}", "public, max-age=31536000, immutable"},
		{"GET", "/assets/missing.js", html, 404, "err.detail.not_found", "no-store"},
		{"GET", "/assets/dir", html, 404, "err.detail.not_found", "no-store"},
		{"GET", "/plugin-assets/demo/index.html", html, 404, "err.detail.not_found", "no-store"},
		{"GET", "/favicon.ico", "*/*", 200, "icon", "no-cache"},
		{"GET", "/api/nothing", html, 404, "err.detail.http.unknown_http_op", "no-store"},
		{"GET", "/api/op/identity.whoami", html, 404, "err.detail.http.unknown_http_op", "no-store"},
		{"GET", "/../index.html", html, 200, "console", "no-store"},
		{"DELETE", "/hosts/local/services/x", html, 404, "err.detail.http.unknown_http_op", "no-store"},
	}
	for _, c := range cases {
		hdr := map[string]string{}
		if c.accept != "" {
			hdr["Accept"] = c.accept
		}
		w := do(s, c.method, c.path, "", hdr)
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.body) || w.Header().Get("Cache-Control") != c.cache {
			t.Errorf("%s %s (Accept %q): %d %q cache %q", c.method, c.path, c.accept, w.Code, w.Body, w.Header().Get("Cache-Control"))
		}
		if c.method == "HEAD" && w.Body.Len() != 0 {
			t.Errorf("HEAD %s answered a body", c.path)
		}
		page := c.code == 200 && c.body == "console" || c.method == "HEAD" && c.cache == "no-store"
		if csp := w.Header().Get("Content-Security-Policy"); page != strings.Contains(csp, "script-src 'self'") {
			t.Errorf("%s %s: CSP %q", c.method, c.path, csp)
		}
	}
	if w := do(s, http.MethodGet, "/assets/app-1a2b3c.js", "", nil); !strings.HasPrefix(w.Header().Get("Content-Type"), "text/javascript") {
		t.Errorf("content type %q", w.Header().Get("Content-Type"))
	}
	s.Site = nil
	if w := do(s, http.MethodGet, "/", "", map[string]string{"Accept": html}); w.Code != 404 {
		t.Errorf("no site: %d", w.Code)
	}
}
