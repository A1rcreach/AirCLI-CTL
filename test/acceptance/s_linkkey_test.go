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
// the CTL service account ctlacc and the client bundle the daemon's link
// CA issues to it (root:ctlacc 0640). The CTL service itself talks to the
// daemon on api.sock (plans with plaintext travel only there); these tests
// dial the TCP link directly, over a non-loopback address when the host
// has one.
const (
	linkUser   = "ctlacc"
	linkBundle = "/etc/airctl/link.pem"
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
// the daemon serves a request on it.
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
	// access.classes: a daemon operation only the CTL link may call
	return c.Call(api.OpAccessClasses, api.Empty{}, &out) == nil
}

func linkCurrent(t *testing.T) api.LinkStatusResult {
	var st api.LinkStatusResult
	r := ok(t, "adm1", "system", "link", "status", "ctl")
	if err := json.Unmarshal([]byte(r.Out), &st); err != nil {
		t.Fatalf("status: %v", err)
	}
	return st
}

// Rotation of the mutual TLS link without restart or disconnect: the
// daemon issues the next certificate into the bundle (root:<CTL group>
// 0640) and revokes the one before at once; an established connection
// keeps working, a new connection with the old bundle is refused and one
// with the new bundle admitted. A bundle without its certificate is
// refused.
func TestS_LinkCertRotationWithoutDisconnect(t *testing.T) {
	deny(t, api.CodeDenied, "alice", "system", "link", "rotate", "ctl", "--yes")
	before := linkCurrent(t).Current
	oldBundle := readBundle(t)
	old, alive := linkDial(t, oldBundle)
	if !alive {
		t.Fatal("current certificate refused")
	}
	defer old.Close()
	ok(t, "adm1", "system", "link", "rotate", "ctl", "--yes")
	if cur := linkCurrent(t).Current; cur != before+1 {
		t.Fatalf("generation %d after %d", cur, before)
	}
	newBundle := readBundle(t)
	if bytes.Equal(oldBundle, newBundle) {
		t.Fatal("the bundle did not change")
	}
	fi, err := os.Stat(linkBundle)
	if err != nil || fi.Mode().Perm() != 0o640 || fi.Sys().(*syscall.Stat_t).Uid != 0 || int(fi.Sys().(*syscall.Stat_t).Gid) != linkGID() {
		t.Fatalf("bundle %v %v", fi.Mode(), err)
	}
	if !linkAlive(old) {
		t.Fatal("established connection dropped by the rotation")
	}
	if c, alive := linkDial(t, oldBundle); alive {
		c.Close()
		t.Fatal("the revoked certificate admitted")
	}
	c, alive := linkDial(t, newBundle)
	if !alive {
		t.Fatal("the new certificate refused")
	}
	c.Close()
	// the key alone, without a certificate, is no credential
	cut := newBundle[bytes.Index(newBundle, []byte("-----BEGIN EC PRIVATE KEY")):]
	if _, err := tlsbundle.ClientConfig(cut, api.LinkServerName); err == nil {
		t.Fatal("a bundle without the client certificate accepted")
	}
}

// linkGID is the CTL service account's primary gid.
func linkGID() int {
	var gid int
	for _, ch := range strings.TrimSpace(must("id", "-g", linkUser)) {
		gid = gid*10 + int(ch-'0')
	}
	return gid
}
