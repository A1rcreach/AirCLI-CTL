package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/linkca"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/daemon"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// The CTL's MutualTLSLink dials the host agent's mutual TLS admission with the
// bundle file and verifies the host agent by its link name; a missing bundle
// is the host agent being unavailable.
func TestMutualTLSLinkDial(t *testing.T) {
	t.Parallel()
	fs := hostfake.NewFiles("/secrets", "/aircreach/.airctl/secrets/channels")
	ca := newCA(t, fs, "/secrets/linkca")
	ctl := &linkca.Link{CA: ca, Name: "ctl", File: "/aircreach/.airctl/secrets/channels/ctl.pem", GID: 900}
	if err := ctl.Ensure(); err != nil {
		t.Fatal(err)
	}
	b, _, err := fs.ReadFile(ctl.File, 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "ctl.pem")
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	adm := daemon.MutualTLSAdmission{Config: ca.ServerConfig("ctl"), Peer: access.Peer{UID: 900, GID: 900}, Clock: clock.System{}, Timeout: time.Second}
	admitted := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			admitted <- err
			return
		}
		conn, _, err := adm.Admit(c)
		if err == nil {
			_ = conn.Close()
		}
		admitted <- err
	}()
	link := server.MutualTLSLink{Addr: ln.Addr().String(), Bundle: file}
	if link.Private() {
		t.Error("plaintext plans travel only over the unix link")
	}
	if _, err := link.Dial(); err != nil {
		t.Fatal(err)
	}
	if err := <-admitted; err != nil {
		t.Fatalf("admission: %v", err)
	}
	var ue *apiclient.UnavailableError
	if _, err := (server.MutualTLSLink{Addr: ln.Addr().String(), Bundle: file + ".missing"}).Dial(); !errors.As(err, &ue) {
		t.Errorf("missing bundle: %v", err)
	}
}
