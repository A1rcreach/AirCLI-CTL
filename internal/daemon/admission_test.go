package daemon

import (
	"encoding/hex"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakes"
)

// The TCP link admits only a connection whose first frame carries the
// shared secret; the admitted peer is the configured CTL service account.
func TestSharedSecretAdmission(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef\x00\xff")
	clk := &fakes.Clock{}
	clk.Set(time.Unix(1<<40, 0)) // deadline far ahead: the pipe never times out here
	adm := SharedSecretAdmission{Secret: secret, Peer: access.Peer{UID: 900, GID: 900}, Clock: clk}
	cases := []struct {
		name string
		send func(net.Conn)
		ok   bool
	}{
		{"right proof", func(c net.Conn) { _ = api.WriteFrame(c, api.LinkHello{Proof: hex.EncodeToString(secret)}) }, true},
		{"wrong proof", func(c net.Conn) { _ = api.WriteFrame(c, api.LinkHello{Proof: hex.EncodeToString([]byte("guess"))}) }, false},
		{"raw secret", func(c net.Conn) { _ = api.WriteFrame(c, api.LinkHello{Proof: string(secret)}) }, false},
		{"request instead of hello", func(c net.Conn) { _ = api.WriteFrame(c, api.Request{Op: api.OpIdentityWhoami}) }, false},
		{"no frame", func(c net.Conn) { c.Close() }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, cli := net.Pipe()
			defer srv.Close()
			go c.send(cli)
			p, err := adm.Admit(srv)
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
	p, err := PeerCredAdmission{}.Admit(c)
	if err != nil || p.PID == 0 {
		t.Fatalf("peer %+v err %v", p, err)
	}
	srv, cli := net.Pipe()
	defer cli.Close()
	if _, err := (PeerCredAdmission{}).Admit(srv); err == nil {
		t.Error("a non-unix connection was admitted by peer credentials")
	}
}
