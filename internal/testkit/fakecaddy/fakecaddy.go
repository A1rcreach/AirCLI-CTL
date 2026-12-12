// Package fakecaddy is Caddy's admin API on a unix socket for tests:
// POST /adapt refuses a Caddyfile containing the word "invalid-directive",
// POST /load records the configuration (or fails while SetFail is on).
package fakecaddy

import (
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
)

// Admin is a running fake admin endpoint.
type Admin struct {
	Socket string
	mu     sync.Mutex
	loaded []string
	fail   bool
	srv    *http.Server
}

// Serve listens on socket and serves until Close.
func Serve(socket string) (*Admin, error) {
	_ = os.Remove(socket)
	l, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	a := &Admin{Socket: socket}
	a.srv = &http.Server{Handler: a}
	go func() { _ = a.srv.Serve(l) }()
	return a, nil
}

// Close stops serving.
func (a *Admin) Close() error { return a.srv.Close() }

// SetFail makes /load fail (true) or succeed (false).
func (a *Admin) SetFail(on bool) { a.mu.Lock(); a.fail = on; a.mu.Unlock() }

// Loaded returns every configuration loaded so far.
func (a *Admin) Loaded() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.loaded...)
}

// Current is the live configuration ("" before the first load).
func (a *Admin) Current() string {
	l := a.Loaded()
	if len(l) == 0 {
		return ""
	}
	return l[len(l)-1]
}

func (a *Admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "text/caddyfile" {
		http.Error(w, "want POST text/caddyfile", http.StatusBadRequest)
		return
	}
	switch r.URL.Path {
	case "/adapt":
		if strings.Contains(string(b), "invalid-directive") {
			http.Error(w, "adapting config: unrecognized directive", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("{\"result\":{}}"))
	case "/load":
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.fail {
			http.Error(w, "loading new config: listener busy", http.StatusInternalServerError)
			return
		}
		a.loaded = append(a.loaded, string(b))
	default:
		http.NotFound(w, r)
	}
}
