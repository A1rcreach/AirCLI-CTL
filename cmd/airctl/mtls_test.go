package main

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/linkca"
	"github.com/A1rcreach/AirCLI-CTL/internal/daemon"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/tlsbundle"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func newCA(t *testing.T, fs *hostfake.Files, dir string) *linkca.CA {
	t.Helper()
	ca := &linkca.CA{Creds: &hostfake.Creds{}, Files: fs, Clock: clock.System{}, IDs: ids.Random{Clock: clock.System{}}, Dir: dir}
	if err := ca.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	return ca
}

func bundleConfig(t *testing.T, fs *hostfake.Files, file string) *tls.Config {
	t.Helper()
	b, _, err := fs.ReadFile(file, 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	c, err := tlsbundle.ClientConfig(b, linkca.ServerName)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A mutual TLS link admits exactly a current client certificate of the
// host agent's link CA for that link: no certificate, a revoked (rotated)
// one, one of another CA or of another link is refused; the CA survives
// a reopen (its key sealed, opened only by linkca).
func TestMutualTLSAdmission(t *testing.T) {
	t.Parallel()
	fs := hostfake.NewFiles("/secrets", "/aircreach/.airctl/secrets/channels")
	ca := newCA(t, fs, "/secrets/linkca")
	ctl := &linkca.Link{CA: ca, Name: "ctl", File: "/aircreach/.airctl/secrets/channels/ctl.pem", GID: 900}
	if err := ctl.Ensure(); err != nil {
		t.Fatal(err)
	}
	old := bundleConfig(t, fs, ctl.File)
	if err := ctl.Rotate(ca.CurrentSerial("ctl"), nil); err != nil {
		t.Fatal(err)
	}
	cur := bundleConfig(t, fs, ctl.File)
	remote := &linkca.Link{CA: ca, Name: "remote", File: "/aircreach/.airctl/secrets/channels/remote.pem", GID: 900}
	if err := remote.Ensure(); err != nil {
		t.Fatal(err)
	}
	otherLink := bundleConfig(t, fs, remote.File)
	other := newCA(t, fs, "/secrets/other")
	if err := (&linkca.Link{CA: other, Name: "ctl", File: "/aircreach/.airctl/secrets/channels/foreign.pem", GID: 900}).Rotate("", nil); err != nil {
		t.Fatal(err)
	}
	foreign := bundleConfig(t, fs, "/aircreach/.airctl/secrets/channels/foreign.pem")
	foreign.RootCAs = cur.RootCAs // it trusts our server; its own certificate is another CA's
	none := cur.Clone()
	none.Certificates = nil

	// reopened from its files: the same CA, the same revocations
	again := newCA(t, fs, "/secrets/linkca")
	adm := daemon.MutualTLSAdmission{Config: again.ServerConfig("ctl"), Link: "ctl", Peer: access.Peer{UID: 900, GID: 900}, Clock: clock.System{}, Timeout: 100 * time.Millisecond}
	for _, c := range []struct {
		name string
		cfg  *tls.Config
		ok   bool
	}{{"current certificate", cur, true}, {"no certificate", none, false}, {"revoked certificate", old, false},
		{"another CA", foreign, false}, {"another link's certificate", otherLink, false}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			srv, cli := net.Pipe()
			defer srv.Close()
			defer cli.Close()
			go func() { _ = tls.Client(cli, c.cfg).Handshake() }()
			conn, p, err := adm.Admit(srv)
			if c.ok != (err == nil) {
				t.Fatalf("err=%v", err)
			}
			if c.ok && (p.UID != 900 || !p.TCP() || p.Cert.Link != "ctl" || !again.Valid("ctl", p.Cert.Serial) || conn == nil) {
				t.Errorf("peer %+v", p)
			}
		})
	}
}
