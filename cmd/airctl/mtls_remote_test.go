package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/linkca"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/tlsbundle"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// The remote CLI entry with mutual TLS: it listens on any address,
// presents the server bundle the link CA issued and admits a remote
// certificate the link CA signed from the remote host's own request until
// it is revoked; no certificate, or the shared-secret strategy on a
// non-loopback address, is refused.
func TestRemoteEntryMutualTLS(t *testing.T) {
	t.Parallel()
	fs := hostfake.NewFiles("/secrets", "/aircreach/.airctl/secrets/channels")
	ca := newCA(t, fs, "/secrets/linkca")
	entry := &linkca.Link{CA: ca, Name: api.ChannelRemote, File: "/aircreach/.airctl/secrets/channels/remote.pem", GID: 900, Server: true, ServerName: api.RemoteServerName}
	if err := entry.Ensure(); err != nil {
		t.Fatal(err)
	}
	b, _, err := fs.ReadFile(entry.File, 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "remote.pem")
	if err := os.WriteFile(bundle, b, 0o600); err != nil {
		t.Fatal(err)
	}

	// the remote host: its own key and request; the CA signs the request
	k, err := ecdsa.GenerateKey(elliptic.P256(), nil)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := ca.SignRemote("r1", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))); err != nil {
		t.Fatal(err)
	}
	all, err := ca.ChannelCerts()
	var certs []api.ChannelCert
	for _, c := range all {
		if c.Channel == api.ChannelRemotePrefix+"r1" {
			certs = append(certs, c)
		}
	}
	if err != nil || len(certs) != 1 || certs[0].Fingerprint == "" {
		t.Fatalf("certs %v %v", certs, err)
	}
	kder, _ := x509.MarshalECPrivateKey(k)
	client, err := tlsbundle.ClientConfig(append([]byte(certs[0].Certificate), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})...), api.RemoteServerName)
	if err != nil {
		t.Fatal(err)
	}
	none := client.Clone()
	none.Certificates = nil

	adm := ctlserver.TLSAdmission{Bundle: bundle, Now: time.Now, Timeout: 100 * time.Millisecond,
		Verify: func(_ context.Context, serial, cn string) (string, error) { return ca.VerifyRemote(serial, cn) }}
	var admitted ctlserver.RemotePeer
	admit := func(cfg *tls.Config) error {
		srv, cli := net.Pipe()
		defer srv.Close()
		defer cli.Close()
		go func() { _ = tls.Client(cli, cfg).Handshake() }()
		c, p, err := adm.Admit(context.Background(), srv)
		if err == nil {
			admitted = p
			_ = cli.Close()
			_ = c.Close()
		}
		return err
	}
	if err := admit(client); err != nil {
		t.Fatalf("current certificate: %v", err)
	}
	if admitted.Serial != certs[0].Serial || admitted.CommonName != "airctl-remote-r1" {
		t.Fatalf("admitted %+v", admitted)
	}
	if err := adm.Recheck(context.Background(), admitted); err != nil {
		t.Fatalf("recheck before the revocation: %v", err)
	}
	if err := admit(none); err == nil {
		t.Fatal("no certificate admitted")
	}
	if ok, err := ca.Revoke(api.ChannelRemotePrefix + "r1"); !ok || err != nil {
		t.Fatalf("revoke: %v %v", ok, err)
	}
	if err := adm.Recheck(context.Background(), admitted); err == nil {
		t.Fatal("an open connection's next request passes after the revocation")
	}
	if err := admit(client); err == nil {
		t.Fatal("a revoked certificate admitted")
	}
}
