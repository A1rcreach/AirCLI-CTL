//go:build harness

package acceptance

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/tlsbundle"
)

// The remote CLI entry of the acceptance config is mutual TLS on every
// address: the host agent's link CA issues the entry's server bundle; the
// remote user (root here) makes its own key and certificate request and
// an administrator has it signed (cert remote-cli issue).
const (
	remoteListen  = "0.0.0.0:7445"
	remoteBundle  = channelsDir + "/remote.pem"
	remoteSession = "/root/.config/airctl/remote-session"
	// remoteClientKey is the remote user's own private key (theirs, mode
	// 0600, as the CLI requires) and remoteClientCert the certificate the
	// link CA signed for it, with the CA certificate.
	remoteClientKey  = "/root/.config/airctl/remote.key"
	remoteClientCert = "/root/.config/airctl/remote.crt"
	remoteCertName   = "acc"
)

// remoteAddr is where the remote CLI dials the entry (a non-loopback
// address when the host has one).
var remoteAddr = net.JoinHostPort(hostIP(), "7445")

// issueRemoteCert makes key (when absent) and a certificate request, and
// has the link CA sign it as name into cert.
func issueRemoteCert(name, key, cert string) {
	must("mkdir", "-p", "/root/.config/airctl")
	csr := must("/usr/local/bin/airctl", "cert", "remote-cli", "request", "--key", key)
	dir, err := os.MkdirTemp("", "airctl-acc-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	f := filepath.Join(dir, name+".csr")
	if err := os.WriteFile(f, []byte(csr), 0o644); err != nil {
		panic(err)
	}
	must("/usr/local/bin/airctl", "cert", "remote-cli", "issue", name, "--csr", f, "--out", cert, "--yes")
}

func remote(args ...string) []string {
	return append([]string{"--remote", remoteAddr, "--remote-cert-key", remoteClientKey, "--remote-cert", remoteClientCert, "--session-file", remoteSession}, args...)
}

// R-CLI: a remote airctl reaches the control service's remote CLI entry with
// its certificate, signs an account in and acts exactly as that account;
// without a valid certificate or a session it gets nothing, and a revoked
// certificate is refused from its next request on.
func TestR_RemoteCLI(t *testing.T) {
	const pw = "a long remote password"
	if r := asIn("root", pw+"\n", "identity", "passwd", "bob", "--from-stdin"); r.Code != 0 {
		t.Fatalf("passwd: %s", r.Err)
	}
	if r := as("root", remote("identity", "whoami")...); r.Code == 0 || !strings.Contains(r.Err, "not signed in") {
		t.Fatalf("whoami before login: %s", r)
	}
	if r := asIn("root", "wrong password\n", remote("identity", "login", "bob", "--from-stdin")...); r.Code == 0 {
		t.Fatal("login with a wrong password")
	}
	if r := asIn("root", pw+"\n", remote("identity", "login", "bob", "--from-stdin")...); r.Code != 0 {
		t.Fatalf("login: %s", r)
	}
	who := decode[api.WhoamiResult](t, ok(t, "root", remote("identity", "whoami")...))
	if who.Account != "bob" || !slices.Equal(who.Roles, []string{"member"}) || who.Delegate != "remote-cli" || who.Via != "remote-cli" {
		t.Fatalf("whoami remote: %+v", who)
	}
	// bob's rights, not root's (the local caller): admin operations are refused
	deny(t, api.CodeDenied, "root", remote("identity", "account", "list")...)
	// a certificate with another key is refused before any request
	other := "/root/.config/airctl/other.key"
	must("/usr/local/bin/airctl", "cert", "remote-cli", "request", "--key", other)
	if r := as("root", "--remote", remoteAddr, "--remote-cert-key", other, "--remote-cert", remoteClientCert, "--session-file", remoteSession, "identity", "whoami"); r.Code == 0 {
		t.Fatal("a certificate with another key admitted")
	}
	ok(t, "root", remote("identity", "logout")...)
	if r := as("root", remote("identity", "whoami")...); r.Code == 0 {
		t.Fatal("whoami after logout")
	}

	// a second remote host: only an administrator issues and revokes;
	// once revoked, its next request is refused
	tmpKey, tmpCert, tmpSession := "/root/.config/airctl/tmp.key", "/root/.config/airctl/tmp.crt", "/root/.config/airctl/tmp-session"
	csr := must("/usr/local/bin/airctl", "cert", "remote-cli", "request", "--key", tmpKey)
	csrFile := filepath.Join(t.TempDir(), "tmp.csr")
	if err := os.WriteFile(csrFile, []byte(csr), 0o644); err != nil {
		t.Fatal(err)
	}
	deny(t, api.CodeDenied, "bob", "cert", "remote-cli", "issue", "tmp", "--csr", csrFile, "--yes")
	issued := decode[api.CertRemoteIssueResult](t, ok(t, "adm1", "cert", "remote-cli", "issue", "tmp", "--csr", csrFile, "--yes"))
	if err := os.WriteFile(tmpCert, []byte(issued.Cert.Certificate), 0o644); err != nil {
		t.Fatal(err)
	}
	tmp := func(args ...string) []string {
		return append([]string{"--remote", remoteAddr, "--remote-cert-key", tmpKey, "--remote-cert", tmpCert, "--session-file", tmpSession}, args...)
	}
	if r := asIn("root", pw+"\n", tmp("identity", "login", "bob", "--from-stdin")...); r.Code != 0 {
		t.Fatalf("login with the second certificate: %s", r)
	}
	// a connection opened with the certificate before its revocation
	held := remoteConn(t, tmpCert, tmpKey)
	defer held.Close()
	if r := remoteRequest(t, held, "1"); r.Error != nil && r.Error.Code == api.CodeDenied {
		t.Fatalf("before the revocation: %+v", r)
	}
	deny(t, api.CodeDenied, "bob", "cert", "remote-cli", "revoke", "tmp", "--reason", "x", "--yes")
	ok(t, "adm1", "cert", "remote-cli", "revoke", "tmp", "--reason", "acceptance", "--yes")
	// its next request is refused and the connection closes
	if r := remoteRequest(t, held, "2"); r.Error == nil || r.Error.Code != api.CodeDenied || r.Error.Text.Key != "err.detail.cert.revoked" {
		t.Fatalf("an open connection's next request after the revocation: %+v", r)
	}
	if _, err := api.ReadFrame(held); err == nil {
		t.Fatal("the connection stays open after its certificate was revoked")
	}
	if r := as("root", tmp("identity", "whoami")...); r.Code == 0 {
		t.Fatal("a revoked certificate admitted")
	}
	list := decode[api.ChannelCertsResult](t, ok(t, "adm1", "cert", "remote-cli", "list"))
	var revoked bool
	for _, c := range list.Certs {
		if c.Channel == "remote/tmp" && c.Serial == issued.Cert.Serial {
			revoked = c.RevokedAt != 0
		}
	}
	if !revoked {
		t.Fatalf("list %+v", list.Certs)
	}
}

// remoteConn opens a mutual TLS connection to the remote CLI entry with
// a certificate file (certificate and CA) and its key file.
func remoteConn(t *testing.T, certFile, keyFile string) net.Conn {
	t.Helper()
	crt, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := tlsbundle.ClientConfig(append(crt, key...), api.RemoteServerName)
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", remoteAddr, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// remoteRequest sends an anonymous identity.whoami on c and reads the
// answer.
func remoteRequest(t *testing.T, c net.Conn, id string) api.Response {
	t.Helper()
	if err := api.WriteFrame(c, api.Request{ID: id, Op: api.OpIdentityWhoami, Via: "remote-cli", Params: json.RawMessage("{}")}); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	raw, err := api.ReadFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	var r api.Response
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r
}
