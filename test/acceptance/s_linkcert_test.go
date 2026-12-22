//go:build harness

package acceptance

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/tlsbundle"
)

// The CTL link of the acceptance config is mutual TLS on every address:
// the control service account ctlacc and the client bundle the host agent's link
// CA issues to it (root:ctlacc 0640). The control service itself talks to the
// host agent on api.sock (plans with plaintext travel only there); these tests
// dial the TCP link directly, over a non-loopback address when the host
// has one.
const (
	linkUser   = "ctlacc"
	linkBundle = channelsDir + "/link.pem"
	linkListen = "0.0.0.0:7443"
)

// linkAddr is where the tests dial the CTL link.
var linkAddr = net.JoinHostPort(hostIP(), "7443")

// hostIP is the host's first non-loopback IPv4 address (127.0.0.1 when
// it has none).
func hostIP() string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	return "127.0.0.1"
}

// readBundle reads the CTL link's client bundle (never printed).
func readBundle(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(linkBundle)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// linkDial opens a TCP link connection with bundle and reports whether
// the host agent serves a request on it.
func linkDial(t *testing.T, bundle []byte) (*apiclient.Client, bool) {
	t.Helper()
	cfg, err := tlsbundle.ClientConfig(bundle, api.LinkServerName)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", linkAddr, cfg)
	if err != nil {
		return nil, false
	}
	cl := apiclient.Wrap(c)
	if !linkAlive(cl) {
		cl.Close()
		return nil, false
	}
	return cl, true
}

func linkAlive(c *apiclient.Client) bool {
	var out json.RawMessage
	// state.host: an internal daemon operation only the CTL link (or root) may call
	return c.Call(api.OpStateHost, api.Empty{}, &out) == nil
}

// The mutual TLS link's credential: the bundle the host agent's link CA
// issued is root:<CTL group> 0640 and admitted; the key alone, without
// its certificate, is no credential.
func TestS_LinkBundleAdmission(t *testing.T) {
	bundle := readBundle(t)
	fi, err := os.Stat(linkBundle)
	if err != nil || fi.Mode().Perm() != 0o640 || fi.Sys().(*syscall.Stat_t).Uid != 0 || int(fi.Sys().(*syscall.Stat_t).Gid) != linkGID() {
		t.Fatalf("bundle %v %v", fi.Mode(), err)
	}
	c, alive := linkDial(t, bundle)
	if !alive {
		t.Fatal("the current certificate refused")
	}
	c.Close()
	cut := bundle[bytes.Index(bundle, []byte("-----BEGIN EC PRIVATE KEY")):]
	if _, err := tlsbundle.ClientConfig(cut, api.LinkServerName); err == nil {
		t.Fatal("a bundle without the client certificate accepted")
	}
}

// The System section lists both TCP links with their certificate
// generation, to administrators only.
func TestS_SystemConfigListsLinks(t *testing.T) {
	deny(t, api.CodeDenied, "bob", "system", "config", "show")
	s := decode[api.SystemConfigResult](t, ok(t, "adm1", "system", "config", "show"))
	if s.Control.RemoteCLIListen != remoteListen || !s.Control.Configured || s.Agent.ControlUnit != ctlServiceUnit || len(s.Channels) != 2 ||
		s.Channels[0].Channel != api.ChannelCTL || s.Channels[1].Channel != api.ChannelRemote || s.Channels[0].Current < 1 || s.Channels[1].Current < 1 {
		t.Fatalf("system config %+v", s)
	}
}

// linkGID is the control service account's primary gid.
func linkGID() int {
	var gid int
	for _, ch := range strings.TrimSpace(must("id", "-g", linkUser)) {
		gid = gid*10 + int(ch-'0')
	}
	return gid
}

// Revoking the CTL link's certificate (cert.channel.revoke): only an
// administrator, only the current serial; the host agent issues the next
// certificate in the same step. A connection made with the revoked
// certificate is refused at its next request, the old bundle no longer
// passes the handshake, the new bundle (rewritten in place,
// root:<CTL group> 0640) is admitted, and the event names both.
func TestS_LinkCertRevoke(t *testing.T) {
	list := decode[api.ChannelCertsResult](t, ok(t, "adm1", "cert", "channel", "list"))
	var cur api.ChannelCert
	for _, c := range list.Certs {
		if c.Channel != api.ChannelCTL {
			t.Fatalf("cert channel list shows %s", c.Channel)
		}
		if c.RevokedAt == 0 {
			cur = c
		}
	}
	if cur.Serial == "" || cur.Fingerprint == "" {
		t.Fatalf("no current CTL link certificate: %+v", list.Certs)
	}
	deny(t, api.CodeDenied, "bob", "cert", "channel", "list")
	deny(t, api.CodeDenied, "bob", "cert", "channel", "revoke", "ctl", "--serial", cur.Serial, "--reason", "x", "--yes")
	deny(t, api.CodeInvalid, "adm1", "cert", "channel", "revoke", "remote", "--serial", cur.Serial, "--reason", "x", "--yes")
	deny(t, api.CodeConflict, "adm1", "cert", "channel", "revoke", "ctl", "--serial", "abc", "--reason", "x", "--yes")
	old := readBundle(t)
	held, alive := linkDial(t, old)
	if !alive {
		t.Fatal("the current certificate refused")
	}
	defer held.Close()
	res := decode[api.CertChannelRevokeResult](t, ok(t, "adm1", "cert", "channel", "revoke", "ctl", "--serial", cur.Serial, "--reason", "acceptance", "--yes"))
	if res.Revoked.Serial != cur.Serial || res.Revoked.RevokedAt == 0 || res.Current.Serial == cur.Serial || res.Current.Generation != cur.Generation+1 ||
		strings.Contains(res.Current.Certificate, "PRIVATE") {
		t.Fatalf("revoke result %+v", res)
	}
	if linkAlive(held) {
		t.Fatal("a connection on the revoked certificate is still served")
	}
	if c, alive := linkDial(t, old); alive {
		c.Close()
		t.Fatal("the revoked bundle is admitted")
	}
	now := readBundle(t)
	fi, err := os.Stat(linkBundle)
	if bytes.Equal(now, old) || err != nil || fi.Mode().Perm() != 0o640 || int(fi.Sys().(*syscall.Stat_t).Gid) != linkGID() {
		t.Fatalf("bundle not replaced as root:<CTL group> 0640: %v", err)
	}
	c, alive := linkDial(t, now)
	if !alive {
		t.Fatal("the new bundle is refused")
	}
	c.Close()
	evs := decode[[]api.Event](t, ok(t, "adm1", "events", "-n", "1000"))
	found := false
	for _, ev := range evs {
		var d api.CertRevoked
		if ev.Kind == api.EventCertChannelRevoked && json.Unmarshal([]byte(ev.Data), &d) == nil && d.Serial == cur.Serial {
			found = d.NewSerial == res.Current.Serial && d.By == "adm1" && d.Reason == "acceptance" && d.OpID == res.OpID
		}
	}
	if !found {
		t.Fatal("no cert.channel_revoked event naming both certificates")
	}
}
