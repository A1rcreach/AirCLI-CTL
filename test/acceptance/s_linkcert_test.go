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

// The mutual TLS link's credential: the bundle the daemon's link CA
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
func TestS_SystemSettingsListLinks(t *testing.T) {
	deny(t, api.CodeDenied, "bob", "system", "settings", "show")
	s := decode[api.SystemSettingsResult](t, ok(t, "adm1", "system", "settings", "show"))
	if s.CTL.RemoteCLIListen != remoteListen || !s.CTL.Configured || s.Daemon.CTLUnit != ctlServiceUnit || len(s.Links) != 2 ||
		s.Links[0].Link != api.LinkCTL || s.Links[1].Link != api.LinkRemote || s.Links[0].Current < 1 || s.Links[1].Current < 1 {
		t.Fatalf("system settings %+v", s)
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
