package daemon

import (
	"net"
	"testing"
	"time"
)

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
