// Package fakecaddy is a stand-in for the caddy program in tests: the
// harness points gateway.program at the airctl-fakecaddy binary built
// from cmd/airctl-fakecaddy, and the base unit runs it like caddy
// ("run --config FILE --adapter caddyfile"). It serves Caddy's admin API
// on the unix socket the configuration's admin directive names:
//
//   - POST /adapt refuses a Caddyfile containing "invalid-directive" and
//     otherwise answers {"result": <adapted>};
//   - POST /load refuses a Caddyfile naming the host LoadRefusedHost or
//     whose "tls CRT KEY" lines name files it cannot read as a key pair
//     (500, the running configuration unchanged), and otherwise makes it
//     the running configuration; the https:// sites with such a line are
//     then served over TLS on Options.TLSAddr with that certificate, by
//     SNI (Run: TLSAddr, the gateway account cannot bind 443);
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
	"strings"
	"sync"
	"time"
)

// TLSAddr is where the stand-in Run starts serves its sites' TLS.
const TLSAddr = "127.0.0.1:18443"

// Options are a stand-in's file reader and TLS address.
type Options struct {
	// ReadFile reads the files a tls line names (nil: os.ReadFile).
	ReadFile func(path string) ([]byte, error)
	// TLSAddr is the TLS listen address ("" = certificates are checked
	// at load but not served).
	TLSAddr string
}

// LoadRefusedHost makes a load fail (a configuration Caddy cannot run).
const LoadRefusedHost = "load-refused.example.org"

// Adapt is the adapted form of a Caddyfile.
func Adapt(caddyfile string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{"@caddyfile": caddyfile})
	return b
}

// AdminSocket is the unix socket a Caddyfile's admin directive names
// ("admin unix/<path>"), "" when it names none.
func AdminSocket(caddyfile string) string {
	for _, l := range strings.Split(caddyfile, "\n") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(l), "admin unix/"); ok {
			return strings.TrimSpace(p)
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
	tlsLn   net.Listener
	tlsSrv  *http.Server
}

// Serve serves the admin API on socket, running initial, until Close.
func Serve(socket, initial string, opt Options) (*Admin, error) {
	_ = os.Remove(socket)
	l, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socket, 0o660); err != nil {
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
	if a.tlsSrv != nil {
		_ = a.tlsSrv.Close()
	}
	a.mu.Unlock()
	return a.srv.Close()
}

// ServedTLS is the address the sites' TLS is served on ("" before a
// load with certificates or without Options.TLSAddr).
func (a *Admin) ServedTLS() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tlsLn == nil {
		return ""
	}
	return a.tlsLn.Addr().String()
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

// serveTLS starts the TLS listener once (call with a.mu held).
func (a *Admin) serveTLS() error {
	if a.opt.TLSAddr == "" || a.tlsLn != nil || len(a.certs) == 0 {
		return nil
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if c := a.certs[h.ServerName]; c != nil {
			return c, nil
		}
		return nil, fmt.Errorf("no site for %q", h.ServerName)
	}}
	l, err := tls.Listen("tcp", a.opt.TLSAddr, cfg)
	if err != nil {
		return err
	}
	a.tlsLn = l
	a.tlsSrv = &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "fakecaddy "+r.Host)
	})}
	go func() { _ = a.tlsSrv.Serve(l) }()
	return nil
}

// Run starts like caddy run with the Caddyfile at config and serves its
// admin API until it fails.
func Run(config string) error {
	b, err := os.ReadFile(config)
	if err != nil {
		return err
	}
	sock := AdminSocket(string(b))
	if sock == "" {
		return errors.New("the configuration names no admin unix socket")
	}
	a, err := Serve(sock, string(b), Options{TLSAddr: TLSAddr})
	if err != nil {
		return err
	}
	if err := notifyReady(); err != nil {
		return err
	}
	return <-a.done
}

// notifyReady tells systemd the admin endpoint listens with the
// configuration loaded (sd_notify READY=1, as caddy run does under
// Type=notify); without NOTIFY_SOCKET it does nothing.
func notifyReady() error {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return nil
	}
	c, err := net.Dial("unixgram", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte("READY=1"))
	return err
}

// client talks HTTP to the admin API on socket.
func client(socket string) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}}
}

// Running reads the running configuration through the admin API (GET
// /config/), as with the real caddy.
func Running(socket string) (string, error) {
	resp, err := client(socket).Get("http://caddy/config/")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET /config/: %s", resp.Status)
	}
	return string(b), err
}

// Adapted adapts a Caddyfile through the admin API (POST /adapt) and
// returns the result, comparable with Running.
func Adapted(socket, caddyfile string) (string, error) {
	resp, err := client(socket).Post("http://caddy/adapt", "text/caddyfile", strings.NewReader(caddyfile))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		Result json.RawMessage `json:"result"`
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("POST /adapt: %s", resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", err
	}
	return string(out.Result), nil
}

func (a *Admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/config/" {
		a.mu.Lock()
		cur := a.current
		a.mu.Unlock()
		_, _ = w.Write(Adapt(cur))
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
		certs, err := a.siteCerts(string(b))
		if err != nil {
			http.Error(w, "loading new config: "+err.Error(), http.StatusInternalServerError)
			return
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.current, a.certs = string(b), certs
		a.loads++
		if err := a.serveTLS(); err != nil {
			http.Error(w, "loading new config: "+err.Error(), http.StatusInternalServerError)
		}
	default:
		http.NotFound(w, r)
	}
}
