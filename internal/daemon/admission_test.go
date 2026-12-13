package daemon

import (
	"encoding/hex"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/keyring"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// The TCP link admits only a connection whose first frame carries a
// version and proof the link key accepts: after a rotation both versions
// during the grace period. The admitted peer is the configured account.
func TestSharedSecretAdmission(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef\x00\xff")
	clk := &hostfake.Clock{}
	clk.Set(time.Unix(1<<40, 0)) // deadline far ahead: the pipe never times out here
	next := []byte("fedcba9876543210fedcba9876543210")
	path := t.TempDir() + "/link.key"
	uid, gid := os.Getuid(), os.Getgid()
	if err := keyring.Write(path, keyring.Key{Version: 1, Secret: secret}, uid, gid, 0o640); err != nil {
		t.Fatal(err)
	}
	ring, err := keyring.Open(path, keyring.Policy{UID: uint32(uid), GID: int64(gid), Mode: 0o640}, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyring.Write(path, keyring.Key{Version: 2, Secret: next}, uid, gid, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := ring.Reload(); err != nil {
		t.Fatal(err)
	}
	adm := SharedSecretAdmission{Keys: ring, Peer: access.Peer{UID: 900, GID: 900}, Clock: clk}
	cases := []struct {
		name string
		send func(net.Conn)
		ok   bool
	}{
		{"current version", func(c net.Conn) { _ = api.WriteFrame(c, api.LinkHello{Version: 2, Proof: hex.EncodeToString(next)}) }, true},
		{"previous version in grace", func(c net.Conn) { _ = api.WriteFrame(c, api.LinkHello{Version: 1, Proof: hex.EncodeToString(secret)}) }, true},
		{"proof under the wrong version", func(c net.Conn) { _ = api.WriteFrame(c, api.LinkHello{Version: 2, Proof: hex.EncodeToString(secret)}) }, false},
		{"wrong proof", func(c net.Conn) {
			_ = api.WriteFrame(c, api.LinkHello{Version: 2, Proof: hex.EncodeToString([]byte("guess"))})
		}, false},
		{"raw secret", func(c net.Conn) { _ = api.WriteFrame(c, api.LinkHello{Version: 1, Proof: string(secret)}) }, false},
		{"request instead of hello", func(c net.Conn) { _ = api.WriteFrame(c, api.Request{Op: api.OpIdentityWhoami}) }, false},
		{"no frame", func(c net.Conn) { c.Close() }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			go c.send(cli)
			_, p, err := adm.Admit(srv)
			if c.ok != (err == nil) {
				t.Fatalf("err=%v", err)
			}
			if c.ok && p.UID != 900 {
				t.Errorf("peer %+v", p)
			}
			if !c.ok && !errors.Is(err, ErrLinkProof) {
				t.Errorf("err=%v", err)
			}
			cli.Close()
		})
	}
}

// A unix connection is admitted by its kernel credentials.
func TestPeerCredAdmission(t *testing.T) {
	path := t.TempDir() + "/s"
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := net.Dial("unix", path)
		if err == nil {
			defer c.Close()
			time.Sleep(50 * time.Millisecond)
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, p, err := PeerCredAdmission{}.Admit(c)
	if err != nil || p.PID == 0 {
		t.Fatalf("peer %+v err %v", p, err)
	}
	srv, cli := net.Pipe()
	defer cli.Close()
	if _, _, err := (PeerCredAdmission{}).Admit(srv); err == nil {
		t.Error("a non-unix connection was admitted by peer credentials")
	}
}
