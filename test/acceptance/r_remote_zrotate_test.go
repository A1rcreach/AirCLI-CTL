//go:build harness

package acceptance

import (
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
)

// R-ROTATE: the remote CLI's link key rotates through the same
// system.link.* operations as the CTL link's (link "remote"): the file
// gets the next version, the daemon and the CTL service hot-reload it,
// and the remote CLI, given a copy of the new version, gets in. The System section lists
// both links.
func TestR_RemoteLinkRotate(t *testing.T) {
	from, err := keyring.Peek(remoteKey)
	if err != nil {
		t.Fatal(err)
	}
	deny(t, api.CodeDenied, "alice", "system", "link", "rotate", "remote", "--yes")
	rot := decode[api.LinkRotateResult](t, ok(t, "adm1", "system", "link", "rotate", "remote", "--yes"))
	if v, _ := keyring.Peek(remoteKey); rot.Version != from+1 || v != from+1 {
		t.Fatalf("rotated to %d, file holds %d, from %d", rot.Version, v, from)
	}
	var st api.LinkStatusResult
	for i := 0; i < 50; i++ {
		if st = decode[api.LinkStatusResult](t, ok(t, "adm1", "system", "link", "status", "remote")); st.Current == from+1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if st.Current != from+1 || st.Previous != from {
		t.Fatalf("remote link status %+v", st)
	}
	const pw = "a long remote password"
	if r := asIn("root", pw+"\n", "identity", "passwd", "bob", "--from-stdin"); r.Code != 0 {
		t.Fatalf("passwd: %s", r.Err)
	}
	copyRemoteKey()
	var r result
	for i := 0; i < 50; i++ { // the CTL service's reload follows the file
		if r = asIn("root", pw+"\n", remote("identity", "login", "bob", "--from-stdin")...); r.Code == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if r.Code != 0 {
		t.Fatalf("login after rotation: %s", r)
	}
	ok(t, "root", remote("identity", "logout")...)

	deny(t, api.CodeDenied, "bob", "system", "settings", "show")
	s := decode[api.SystemSettingsResult](t, ok(t, "adm1", "system", "settings", "show"))
	if s.CTL.RemoteCLIListen != remoteAddr || !s.CTL.Configured || s.Daemon.CTLUnit != ctlServiceUnit || len(s.Links) != 2 ||
		s.Links[0].Link != api.LinkCTL || s.Links[1].Link != api.LinkRemote || s.Links[1].Current != from+1 {
		t.Fatalf("system settings %+v", s)
	}
}
