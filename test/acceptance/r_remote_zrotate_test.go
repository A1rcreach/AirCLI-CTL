//go:build harness

package acceptance

import (
	"bytes"
	"os"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// R-ROTATE: the remote CLI entry's server certificate rotates through the
// same system.link.* operations as the CTL link (link "remote"): the
// bundle gets the next generation, the CTL service presents it from the
// next connection on, and the remote CLI, trusting the same CA, gets in
// without any change on its side. The System section lists both links.
func TestR_RemoteLinkRotate(t *testing.T) {
	from := decode[api.LinkStatusResult](t, ok(t, "adm1", "system", "link", "status", "remote")).Current
	before, err := os.ReadFile(remoteBundle)
	if err != nil {
		t.Fatal(err)
	}
	deny(t, api.CodeDenied, "alice", "system", "link", "rotate", "remote", "--yes")
	rot := decode[api.LinkRotateResult](t, ok(t, "adm1", "system", "link", "rotate", "remote", "--yes"))
	if rot.Version != from+1 {
		t.Fatalf("rotated to %d from %d", rot.Version, from)
	}
	if after, _ := os.ReadFile(remoteBundle); bytes.Equal(before, after) {
		t.Fatal("the entry's bundle did not change")
	}
	if st := decode[api.LinkStatusResult](t, ok(t, "adm1", "system", "link", "status", "remote")); st.Current != from+1 {
		t.Fatalf("remote link status %+v", st)
	}
	const pw = "a long remote password"
	if r := asIn("root", pw+"\n", "identity", "passwd", "bob", "--from-stdin"); r.Code != 0 {
		t.Fatalf("passwd: %s", r.Err)
	}
	if r := asIn("root", pw+"\n", remote("identity", "login", "bob", "--from-stdin")...); r.Code != 0 {
		t.Fatalf("login after rotation: %s", r)
	}
	ok(t, "root", remote("identity", "logout")...)

	deny(t, api.CodeDenied, "bob", "system", "settings", "show")
	s := decode[api.SystemSettingsResult](t, ok(t, "adm1", "system", "settings", "show"))
	if s.CTL.RemoteCLIListen != remoteListen || !s.CTL.Configured || s.Daemon.CTLUnit != ctlServiceUnit || len(s.Links) != 2 ||
		s.Links[0].Link != api.LinkCTL || s.Links[1].Link != api.LinkRemote || s.Links[1].Current != from+1 {
		t.Fatalf("system settings %+v", s)
	}
}
