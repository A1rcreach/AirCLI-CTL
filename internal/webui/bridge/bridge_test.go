package bridge

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
)

// caller records the envelope and answers like the daemon.
type caller struct {
	env *apiclient.Envelope
	err error
}

func (c caller) CallAs(env apiclient.Envelope, op api.Op, _ any, out any) error {
	*c.env = env
	if c.err != nil {
		return c.err
	}
	*(out.(*json.RawMessage)) = json.RawMessage(`{"op":"` + string(op) + `"}`)
	return nil
}
func (caller) Close() error { return nil }

func serve(t *testing.T, tr Transport, err error) (string, *apiclient.Envelope) {
	t.Helper()
	l, lerr := tr.Listen()
	if lerr != nil {
		t.Fatal(lerr)
	}
	env := &apiclient.Envelope{}
	srv := &http.Server{Handler: &Server{Transport: tr, AllowedHosts: []string{"console.test"},
		Dial: func() (Caller, error) { return caller{env, err}, nil }}, ConnContext: tr.ConnContext}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return l.Addr().String(), env
}

func do(t *testing.T, c *http.Client, url string, hdr map[string]string, body string) (int, map[string]any) {
	t.Helper()
	method := http.MethodGet
	if body != "" {
		method = http.MethodPost
	}
	req, _ := http.NewRequest(method, url, strings.NewReader(body))
	req.Host = "console.test"
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func post(user, proof, confirm string) map[string]string {
	h := map[string]string{RequestHeader: "1", "Content-Type": "application/json"}
	if user != "" {
		h[UserHeader] = user
	}
	if proof != "" {
		h[ProofHeader] = proof
	}
	if confirm != "" {
		h[ConfirmHeader] = confirm
	}
	return h
}

// The default transport: only the gateway account's connections on the
// unix socket are served (SO_PEERCRED).
func TestUnixSocketTransport(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		name string
		peer uint32
		want int
	}{
		{"gateway account", uint32(os.Getuid()), http.StatusOK},
		{"another account", uint32(os.Getuid()) + 1, http.StatusForbidden},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(c.name, " ", "-")+".sock")
			tr := &UnixSocket{Path: path, GID: os.Getgid(), PeerUID: c.peer}
			serve(t, tr, nil)
			if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o660 {
				t.Fatalf("socket mode %v %v", fi.Mode(), err)
			}
			hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", path)
			}}}
			if got, _ := do(t, hc, "http://console.test/api/op/secret.delete", post("alice", "", ""), "{}"); got != c.want {
				t.Fatalf("status %d", got)
			}
		})
	}
}

// The TCP alternative with a shared secret: no proof, a wrong proof, or
// a forged Remote-User without proof are all refused.
func TestSharedSecretTransport(t *testing.T) {
	proof := strings.Repeat("p", 40)
	addr, env := serve(t, &SharedSecret{Addr: "127.0.0.1:0", Proof: []byte(proof)}, nil)
	url := "http://" + addr + "/api/op/secret.delete"
	for _, c := range []struct {
		name string
		hdr  map[string]string
		want int
	}{
		{"no proof (forged Remote-User on loopback)", post("alice", "", ""), http.StatusForbidden},
		{"wrong proof", post("alice", strings.Repeat("x", 40), ""), http.StatusForbidden},
		{"proof without login", post("", proof, ""), http.StatusUnauthorized},
		{"proof and login", post("alice", proof, "secret.delete"), http.StatusOK},
	} {
		if got, _ := do(t, http.DefaultClient, url, c.hdr, "{}"); got != c.want {
			t.Errorf("%s: status %d", c.name, got)
		}
	}
	if *env != (apiclient.Envelope{As: "alice", Via: "web", Confirm: "secret.delete"}) {
		t.Fatalf("envelope %+v", *env)
	}
}

// The TCP alternative with mutual TLS: a client without a certificate of
// the link's CA never gets a response.
func TestMutualTLSTransport(t *testing.T) {
	dir := t.TempDir()
	ca, caKey := cert(t, nil, nil, "link-ca", true)
	srvCert, srvKey := cert(t, ca, caKey, "127.0.0.1", false)
	cliCert, cliKey := cert(t, ca, caKey, "caddy", false)
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, b, 0o600)
		return p
	}
	cfg := TransportConfig{Mode: ModeTCP, TCP: &TCPConfig{Listen: "127.0.0.1:0", Trust: TrustMutualTLS, MutualTLS: &MutualTLSConfig{
		ClientCA: write("ca.pem", pemOf("CERTIFICATE", ca.Raw)), Cert: write("srv.pem", pemOf("CERTIFICATE", srvCert.Raw)),
		Key: write("srv.key", keyPEM(t, srvKey))}}}
	tr, err := NewTransport(cfg, os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := serve(t, tr, nil)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	client := func(certs []tls.Certificate) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", Certificates: certs}}}
	}
	url := "https://" + addr + "/api/op/secret.delete"
	good := tls.Certificate{Certificate: [][]byte{cliCert.Raw}, PrivateKey: cliKey}
	if got, _ := do(t, client([]tls.Certificate{good}), url, post("alice", "", ""), "{}"); got != http.StatusOK {
		t.Fatalf("with client certificate: %d", got)
	}
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader("{}"))
	if _, err := client(nil).Do(req); err == nil {
		t.Fatal("handshake without a client certificate succeeded")
	}
}

// Internal errors reach the browser as the request id only.
func TestInternalErrorShowsRequestIDOnly(t *testing.T) {
	proof := strings.Repeat("p", 40)
	daemonErr := errors.Join(api.Errorf(api.CodeInternal, "secret path /var/lib/x leaked"))
	addr, _ := serve(t, &SharedSecret{Addr: "127.0.0.1:0", Proof: []byte(proof)}, wrapRID(daemonErr, "rid-7"))
	got, body := do(t, http.DefaultClient, "http://"+addr+"/api/op/secret.list", post("alice", proof, ""), "{}")
	e := body["error"].(map[string]any)
	if got != http.StatusInternalServerError || strings.Contains(e["message"].(string), "leaked") || e["request_id"] != "rid-7" {
		t.Fatalf("%d %v", got, e)
	}
}

func wrapRID(err error, rid string) error { return &ridErr{err, rid} }

type ridErr struct {
	err error
	rid string
}

func (e *ridErr) Error() string { return e.err.Error() + " (request " + e.rid + ")" }
func (e *ridErr) Unwrap() error { return e.err }

// The transport is chosen explicitly; tcp without a trust strategy, or
// a section that does not match the mode, refuses to start.
func TestConfigStrict(t *testing.T) {
	base := `"socket":"/run/airctl/api.sock","allowed_hosts":["console.example.com"]`
	ok := []string{
		`{` + base + `,"transport":{"mode":"unix","unix":{"path":"/run/airctl/web.sock","group":"caddy","peer_user":"caddy"}}}`,
		`{` + base + `,"transport":{"mode":"tcp","tcp":{"listen":"127.0.0.1:8443","trust":"shared_secret","shared_secret":{"file":"/run/credentials/airctl-web.service/gateway-proof"}}}}`,
		`{` + base + `,"transport":{"mode":"tcp","tcp":{"listen":"127.0.0.1:8443","trust":"mutual_tls","mutual_tls":{"client_ca_file":"/a","cert_file":"/b","key_file":"/c"}}}}`,
	}
	for _, s := range ok {
		if _, err := Parse([]byte(s)); err != nil {
			t.Errorf("rejected %s: %v", s, err)
		}
	}
	bad := map[string]string{
		"no mode":           `{` + base + `,"transport":{}}`,
		"tcp without trust": `{` + base + `,"transport":{"mode":"tcp","tcp":{"listen":"127.0.0.1:8443"}}}`,
		"trust misspelled":  `{` + base + `,"transport":{"mode":"tcp","tcp":{"listen":"127.0.0.1:8443","trust":"secret"}}}`,
		"tcp not loopback":  `{` + base + `,"transport":{"mode":"tcp","tcp":{"listen":"0.0.0.0:8443","trust":"shared_secret","shared_secret":{"file":"/x"}}}}`,
		"unix with tcp":     `{` + base + `,"transport":{"mode":"unix","unix":{"path":"/s","group":"caddy","peer_user":"caddy"},"tcp":{"listen":"127.0.0.1:1"}}}`,
		"unknown field":     `{` + base + `,"transport":{"mode":"unix","unix":{"path":"/s","group":"caddy","peer_user":"caddy"}},"x":1}`,
		"root peer":         `{` + base + `,"transport":{"mode":"unix","unix":{"path":"/s","group":"caddy","peer_user":"root"}}}`,
	}
	for name, s := range bad {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func cert(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, cn string, isCA bool) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: isCA, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	if isCA {
		tpl.KeyUsage = x509.KeyUsageCertSign
		parent, parentKey = tpl, key
	} else {
		tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

func pemOf(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func keyPEM(t *testing.T, k *ecdsa.PrivateKey) []byte {
	b, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pemOf("EC PRIVATE KEY", b)
}
