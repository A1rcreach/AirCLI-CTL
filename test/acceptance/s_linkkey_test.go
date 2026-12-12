//go:build harness

package acceptance

import (
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
)

// The TCP link of the acceptance config: the CTL service account ctlacc
// and its key file (root:ctlacc 0640), hot-reloaded by the daemon.
const (
	linkUser = "ctlacc"
	linkKey  = "/etc/airctl/link.key"
	linkAddr = "127.0.0.1:7443"
)

// writeLinkKey writes a key version as the rotation would (or with a
// wrong mode to see it refused).
func writeLinkKey(t testing.TB, v int, mode os.FileMode) {
	gid := linkGID()
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(v*31 + i)
	}
	if err := keyring.Write(linkKey, keyring.Key{Version: v, Secret: secret}, 0, gid, mode); err != nil {
		if t == nil {
			panic(err)
		}
		t.Fatal(err)
	}
}

// fileKey reads the key file's version and proof (never printed).
func fileKey(t *testing.T) (int, string) {
	b, err := os.ReadFile(linkKey)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Version int    `json:"version"`
		Key     string `json:"key"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal("malformed key file")
	}
	return f.Version, f.Key
}

// linkDial opens a TCP link connection presenting version/proof and
// reports whether the daemon serves a request on it.
func linkDial(t *testing.T, v int, proof string) (*apiclient.Client, bool) {
	c, err := net.DialTimeout("tcp", linkAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := api.WriteFrame(c, api.LinkHello{Version: v, Proof: proof}); err != nil {
		c.Close()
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

func waitVersion(t *testing.T, v int) {
	deadline := time.Now().Add(10 * time.Second)
	for linkCurrent(t).Current != v {
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not hot-reload version %d", v)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// Rotation hot-reloads without restart or disconnect: an established
// connection keeps working, both versions are admitted for 30 seconds,
// then only the new one. A key file with a loose mode is refused.
func TestS_LinkKeyRotationWithoutDisconnect(t *testing.T) {
	deny(t, api.CodeDenied, "alice", "system", "link", "rotate", "ctl", "--yes")
	oldVer, oldProof := fileKey(t)
	old, alive := linkDial(t, oldVer, oldProof)
	if !alive {
		t.Fatal("current key refused")
	}
	defer old.Close()
	if _, alive := linkDial(t, oldVer, strings.Repeat("0", len(oldProof))); alive {
		t.Fatal("wrong proof admitted")
	}
	ok(t, "adm1", "system", "link", "rotate", "ctl", "--yes")
	rotated := time.Now()
	newVer, newProof := fileKey(t)
	if newVer != oldVer+1 {
		t.Fatalf("rotation wrote version %d after %d", newVer, oldVer)
	}
	if fi, err := os.Stat(linkKey); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("rotated key file mode %v", fi.Mode())
	}
	waitVersion(t, newVer)
	if !linkAlive(old) {
		t.Fatal("established connection dropped by the rotation")
	}
	for _, k := range []struct {
		v int
		p string
	}{{oldVer, oldProof}, {newVer, newProof}} {
		c, alive := linkDial(t, k.v, k.p)
		if !alive {
			t.Fatalf("version %d refused during the grace period", k.v)
		}
		c.Close()
	}
	if st := linkCurrent(t); st.Previous != oldVer {
		t.Fatalf("status previous %d", st.Previous)
	}
	time.Sleep(time.Until(rotated.Add(keyring.Grace + time.Second)))
	if _, alive := linkDial(t, oldVer, oldProof); alive {
		t.Fatal("old version admitted after the grace period")
	}
	if c, alive := linkDial(t, newVer, newProof); !alive {
		t.Fatal("new version refused")
	} else {
		c.Close()
	}
	if !linkAlive(old) {
		t.Fatal("established connection dropped after the grace period")
	}
	// a loose key file is refused and recorded; the current key stays
	writeLinkKey(t, newVer+1, 0o644)
	deadline := time.Now().Add(10 * time.Second)
	for {
		st := linkCurrent(t)
		if n := len(st.Reloads); n > 0 && st.Reloads[n-1].Error != "" {
			if st.Current != newVer {
				t.Fatalf("loose key file loaded: %d", st.Current)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("loose key file not refused")
		}
		time.Sleep(200 * time.Millisecond)
	}
	writeLinkKey(t, newVer+1, 0o640)
	waitVersion(t, newVer+1)
}

// linkGID is the CTL service account's primary gid.
func linkGID() int {
	var gid int
	for _, ch := range strings.TrimSpace(must("id", "-g", linkUser)) {
		gid = gid*10 + int(ch-'0')
	}
	return gid
}
