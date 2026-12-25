// Package fakecaddy is a stand-in for the caddy program in tests: the
// harness points the control service's gateway.program at the
// airctl-fakecaddy binary built from cmd/airctl-fakecaddy, and the control
// service runs it like caddy, as its sandboxed child ("run --config FILE
// --adapter caddyfile", the listeners inherited as descriptors 3, 4 and
// 5). It serves Caddy's admin API
// on the unix socket the configuration's admin directive names:
//
//   - POST /adapt refuses a Caddyfile containing "invalid-directive" and
//     otherwise answers {"result": <adapted>};
//   - POST /load refuses a Caddyfile naming the host LoadRefusedHost,
//     one whose https:// sites bind "fd/N" listeners while HTTP/3 stays on
//     (no global "protocols h1 h2": the real caddy cannot open a QUIC
//     listener on network "fd" and refuses the whole configuration) or
//     whose "tls CRT KEY" lines name files it cannot read as a key pair
//     (500, the running configuration unchanged), and otherwise makes it
//     the running configuration; the https:// sites with such a line are
//     then served over TLS with that certificate, by SNI, on every
//     listener their "bind fd/N" line names (Run: the descriptors the control
//     service passes, as caddy does with network "fd"), and the http://
//     blocks' listeners answer plain HTTP;
//   - GET /config/ answers the running configuration, adapted.
//
// The adapted form of a Caddyfile is {"@caddyfile": text}: a test compares
// GET /config/ with POST /adapt of the file on disk, as it would with the
// real caddy.
package fakecaddy

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/unixhttp"
)

// TLSAddr and HTTPAddr are the harness's public listeners (the https
// and http sockets systemd passes the control service, which hands them to
// the gateway).
const (
	TLSAddr  = "127.0.0.1:18443"
	HTTPAddr = "127.0.0.1:18080"
)

// Options are a stand-in's file reader, listeners and version.
type Options struct {
	// Version is what the sites' answers name ("" = "dev"): the harness
	// tells the generations of an upgrade apart by it.
	Version string
	// ReadFile reads the files a tls line names (nil: os.ReadFile).
	ReadFile func(path string) ([]byte, error)
	// Listener is the listener of a "bind fd/N" line (nil: certificates
	// are checked at load but nothing is served).
	Listener func(fd int) (net.Listener, error)
}

// LoadRefusedHost makes a load fail (a configuration Caddy cannot run).
const LoadRefusedHost = "load-refused.example.org"

// Adapt is the adapted form of a Caddyfile.
func Adapt(caddyfile string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{"@caddyfile": caddyfile})
	return b
}

// AdminSocket is the unix socket a Caddyfile's admin directive names
// ("admin unix/<path>" or "admin unix/<path>|<mode>"), "" when it names
// none.
func AdminSocket(caddyfile string) string {
	for _, l := range strings.Split(caddyfile, "\n") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(l), "admin unix/"); ok {
			p, _, _ = strings.Cut(strings.TrimSpace(p), "|")
			return p
		}
	}
	return ""
}

// Admin is the admin endpoint of a running stand-in.
type Admin struct {
	// Socket is the unix socket it serves on.
	Socket  string
	mu      sync.Mutex
	current string
	loads   int
	srv     *http.Server
	done    chan error
	opt     Options
	certs   map[string]*tls.Certificate // SNI host → certificate of the running configuration
	served  map[int]*http.Server        // descriptor → its server
}

// Serve serves the admin API on socket, running initial, until Close.
func Serve(socket, initial string, opt Options) (*Admin, error) {
	_ = os.Remove(socket)
	l, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	if opt.ReadFile == nil {
		opt.ReadFile = os.ReadFile
	}
	a := &Admin{Socket: socket, current: initial, done: make(chan error, 1), opt: opt}
	a.srv = &http.Server{Handler: a}
	go func() { a.done <- a.srv.Serve(l) }()
	return a, nil
}

// Loads counts the accepted loads.
func (a *Admin) Loads() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.loads
}

// Reset makes conf the running configuration, as a new process started
// from it would.
func (a *Admin) Reset(conf string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.current = conf
}

// Close stops serving.
func (a *Admin) Close() error {
	a.mu.Lock()
	for _, srv := range a.served {
		_ = srv.Close()
	}
	a.mu.Unlock()
	return a.srv.Close()
}

// siteCerts reads the key pair of every "tls CRT KEY" line of conf, by
// the https:// hosts of its block.
func (a *Admin) siteCerts(conf string) (map[string]*tls.Certificate, error) {
	out := map[string]*tls.Certificate{}
	var hosts []string
	for _, l := range strings.Split(conf, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasSuffix(t, "{") && !strings.HasPrefix(l, "\t") {
			hosts = nil
			for _, h := range strings.Split(strings.TrimSuffix(t, "{"), ",") {
				if host, ok := strings.CutPrefix(strings.TrimSpace(h), "https://"); ok {
					hosts = append(hosts, host)
				}
			}
			continue
		}
		f := strings.Fields(t)
		if len(f) != 3 || f[0] != "tls" {
			continue
		}
		crt, err := a.opt.ReadFile(f[1])
		if err != nil {
			return nil, err
		}
		key, err := a.opt.ReadFile(f[2])
		if err != nil {
			return nil, err
		}
		c, err := tls.X509KeyPair(crt, key)
		if err != nil {
			return nil, fmt.Errorf("%s, %s: %w", f[1], f[2], err)
		}
		for _, h := range hosts {
			out[h] = &c
		}
	}
	return out, nil
}

// binds are the descriptors of the "bind fd/N" lines of conf, the https
// blocks' and the http blocks'.
func binds(conf string) (tlsFDs, plainFDs []int) {
	https := false
	for _, l := range strings.Split(conf, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasSuffix(t, "{") && !strings.HasPrefix(l, "\t") {
			https = strings.HasPrefix(t, "https://")
			continue
		}
		f := strings.Fields(t)
		if len(f) < 2 || f[0] != "bind" {
			continue
		}
		for _, a := range f[1:] {
			n, err := strconv.Atoi(strings.TrimPrefix(a, "fd/"))
			if err != nil || !strings.HasPrefix(a, "fd/") {
				continue
			}
			if https {
				tlsFDs = append(tlsFDs, n)
			} else {
				plainFDs = append(plainFDs, n)
			}
		}
	}
	return tlsFDs, plainFDs
}

// quicOnFD reports whether conf has https sites on inherited descriptors
// with HTTP/3 left on: the real caddy refuses such a configuration (its
// default protocols include h3, and network "fd" has no QUIC listener).
func quicOnFD(conf string) bool {
	if tlsFDs, _ := binds(conf); len(tlsFDs) == 0 {
		return false
	}
	for _, l := range strings.Split(conf, "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "protocols" && !slices.Contains(f[1:], "h3") {
			return false
		}
	}
	return true
}

// serve starts serving every listener conf binds that is not served yet
// (call with a.mu held).
func (a *Admin) serve(conf string) error {
	if a.opt.Listener == nil {
		return nil
	}
	tlsFDs, plainFDs := binds(conf)
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if c := a.certs[h.ServerName]; c != nil {
			return c, nil
		}
		return nil, fmt.Errorf("no site for %q", h.ServerName)
	}}
	var started []int
	start := func(fd int, secure bool) error {
		if a.served[fd] != nil {
			return nil
		}
		l, err := a.opt.Listener(fd)
		if err != nil {
			return err
		}
		if secure {
			l = tls.NewListener(l, cfg)
		}
		srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !secure {
				http.Error(w, "fakecaddy "+a.version()+" http "+r.Host, http.StatusServiceUnavailable)
				return
			}
			if r.URL.Path == SlowPath {
				slow(w, r)
				return
			}
			_, _ = io.WriteString(w, "fakecaddy "+a.version()+" "+r.Host)
		})}
		if a.served == nil {
			a.served = map[int]*http.Server{}
		}
		a.served[fd] = srv
		started = append(started, fd)
		go func() { _ = srv.Serve(l) }()
		return nil
	}
	rollback := func() {
		for _, fd := range started {
			if srv := a.served[fd]; srv != nil {
				_ = srv.Close()
				delete(a.served, fd)
			}
		}
	}
	for _, fd := range tlsFDs {
		if err := start(fd, true); err != nil {
			rollback()
			return err
		}
	}
	for _, fd := range plainFDs {
		if err := start(fd, false); err != nil {
			rollback()
			return err
		}
	}
	return nil
}

// SlowPath answers slowly (a long-lived connection through an upgrade):
// one line every 100 ms for the seconds its query parameter s names
// (default 1, at most 120), then "done".
const SlowPath = "/slow"

func slow(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.URL.Query().Get("s"))
	if err != nil || n < 1 || n > 120 {
		n = 1
	}
	f, _ := w.(http.Flusher)
	for i := 0; i < n*10; i++ {
		_, _ = io.WriteString(w, "tick\n")
		if f != nil {
			f.Flush()
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
	_, _ = io.WriteString(w, "done\n")
}

func (a *Admin) version() string {
	if a.opt.Version == "" {
		return "dev"
	}
	return a.opt.Version
}

// grace is the grace_period of conf (0: none).
func grace(conf string) time.Duration {
	for _, l := range strings.Split(conf, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "grace_period "); ok {
			if d, err := time.ParseDuration(strings.TrimSpace(v)); err == nil {
				return d
			}
		}
	}
	return 0
}

// stop is caddy's POST /stop: the listeners close at once, the open
// connections finish within the grace period (then they are cut), and
// the admin endpoint closes (Run returns).
func (a *Admin) stop() {
	a.mu.Lock()
	servers := make([]*http.Server, 0, len(a.served))
	for _, srv := range a.served {
		servers = append(servers, srv)
	}
	g := grace(a.current)
	a.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), max(g, time.Millisecond))
	defer cancel()
	var wg sync.WaitGroup
	for _, srv := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if srv.Shutdown(ctx) != nil {
				_ = srv.Close()
			}
		}()
	}
	wg.Wait()
	_ = a.srv.Close()
}

// inherited is the listener of an inherited descriptor (Run).
func inherited(fd int) (net.Listener, error) {
	f := os.NewFile(uintptr(fd), "fd/"+strconv.Itoa(fd))
	if f == nil {
		return nil, fmt.Errorf("descriptor %d is not open", fd)
	}
	defer f.Close()
	return net.FileListener(f)
}

// Run starts like caddy run with the Caddyfile at config and serves its
// admin API until it fails or is stopped (POST /stop: nil).
func Run(config, version string) error {
	b, err := os.ReadFile(config)
	if err != nil {
		return err
	}
	sock := AdminSocket(string(b))
	if sock == "" {
		return errors.New("the configuration names no admin unix socket")
	}
	a, err := Serve(sock, string(b), Options{Listener: inherited, Version: version})
	if err != nil {
		return err
	}
	if err := <-a.done; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Running reads the running configuration through the admin API (GET
// /config/), as with the real caddy.
func Running(socket string) (string, error) {
	res, err := unixhttp.Client{Socket: socket, Limit: 1 << 20}.Do(context.Background(), http.MethodGet, "/config/", "", nil)
	if err != nil {
		return "", err
	}
	if res.Status != http.StatusOK {
		return "", fmt.Errorf("GET /config/: %d", res.Status)
	}
	return string(res.Body), nil
}

func (a *Admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/config/" {
		a.mu.Lock()
		cur := a.current
		a.mu.Unlock()
		_, _ = w.Write(Adapt(cur))
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/stop" {
		w.WriteHeader(http.StatusOK)
		go a.stop()
		return
	}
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
		out, _ := json.Marshal(map[string]json.RawMessage{"result": Adapt(string(b))})
		_, _ = w.Write(out)
	case "/load":
		if strings.Contains(string(b), LoadRefusedHost) {
			http.Error(w, "loading new config: listener busy", http.StatusInternalServerError)
			return
		}
		if quicOnFD(string(b)) {
			http.Error(w, "loading new config: http app module: start: starting HTTP/3 QUIC listener: network 'fd' cannot handle HTTP/3 connections", http.StatusBadRequest)
			return
		}
		certs, err := a.siteCerts(string(b))
		if err != nil {
			http.Error(w, "loading new config: "+err.Error(), http.StatusInternalServerError)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		if err := a.serve(string(b)); err != nil {
			http.Error(w, "loading new config: "+err.Error(), http.StatusInternalServerError)
			return
		}
		a.current, a.certs = string(b), certs
		a.loads++
	default:
		http.NotFound(w, r)
	}
}
