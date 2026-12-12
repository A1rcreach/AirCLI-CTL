//go:build harness

package acceptance

import (
	"bytes"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
)

const (
	remoteAddr    = "127.0.0.1:7445"
	remoteKey     = "/etc/airctl/remote.key"
	remoteSession = "/root/.config/airctl/remote-session"
)

// writeRemoteKey writes the remote CLI listener's link key (root:root
// 0600) before the daemon starts.
func writeRemoteKey() {
	if err := keyring.Write(remoteKey, keyring.Key{Version: 1, Secret: bytes.Repeat([]byte{0x5c}, 32)}, 0, 0, 0o600); err != nil {
		panic(err)
	}
}

func remote(args ...string) []string {
	return append([]string{"--remote", remoteAddr, "--link-key", remoteKey, "--session-file", remoteSession}, args...)
}

// R-CLI: a remote airctl reaches the daemon over the TCP listener with
// the link key, signs an account in and acts exactly as that account;
// without the key or a session it gets nothing.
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
	if who.User != "bob" || who.Role != "member" || who.Delegate != "remote-cli" || who.Via != "cli-remote" {
		t.Fatalf("whoami remote: %+v", who)
	}
	// bob's rights, not root's (the local caller): admin operations are refused
	deny(t, api.CodeDenied, "root", remote("identity", "account", "list")...)
	// a remote session token is no use on the local socket of another uid,
	// and a wrong link key is refused before any request
	if r := as("root", "--remote", remoteAddr, "--link-key", linkKey, "--session-file", remoteSession, "identity", "whoami"); r.Code == 0 {
		t.Fatal("wrong link key admitted")
	}
	ok(t, "root", remote("identity", "logout")...)
	if r := as("root", remote("identity", "whoami")...); r.Code == 0 {
		t.Fatal("whoami after logout")
	}
}
