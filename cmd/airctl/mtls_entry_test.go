package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/linkca"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// leafOf is the first certificate of a bundle file.
func leafOf(t *testing.T, fs *hostfake.Files, file string) *x509.Certificate {
	t.Helper()
	b, _, err := fs.ReadFile(file, 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The remote CLI entry's server certificate is short-lived, since no
// client checks its revocation: valid 24 hours, renewed by the hourly
// check once fewer than 12 hours remain, and at once by a rotation. A
// leaked entry key can impersonate the entry for at most 24 hours. The
// CTL link's client certificate keeps its own lifetime.
func TestRemoteEntryCertificateIsShortLived(t *testing.T) {
	t.Parallel()
	clk := &hostfake.Clock{}
	clk.Set(time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC))
	fs := hostfake.NewFiles("/secrets", "/aircreach/.airctl/secrets/channels")
	ca := &linkca.CA{Creds: &hostfake.Creds{}, Files: fs, Clock: clk, IDs: ids.Random{Clock: clk}, Dir: "/secrets/linkca"}
	if err := ca.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	entry := &linkca.Link{CA: ca, Name: api.ChannelRemote, File: "/aircreach/.airctl/secrets/channels/remote.pem", GID: 900, Server: true, ServerName: api.RemoteServerName}
	if err := entry.Ensure(); err != nil {
		t.Fatal(err)
	}
	first := leafOf(t, fs, entry.File)
	if got := first.NotAfter.Sub(clk.Now()); got != 24*time.Hour || linkca.EntryLifetime != 24*time.Hour || linkca.EntryRenew != 12*time.Hour {
		t.Fatalf("entry certificate valid for %v", got)
	}
	clk.Advance(11 * time.Hour)
	if err := entry.Ensure(); err != nil {
		t.Fatal(err)
	}
	if leafOf(t, fs, entry.File).SerialNumber.Cmp(first.SerialNumber) != 0 {
		t.Fatal("renewed with more than 12 hours left")
	}
	clk.Advance(2 * time.Hour)
	if err := entry.Ensure(); err != nil {
		t.Fatal(err)
	}
	second := leafOf(t, fs, entry.File)
	if second.SerialNumber.Cmp(first.SerialNumber) == 0 || second.NotAfter.Sub(clk.Now()) != 24*time.Hour {
		t.Fatalf("not renewed with fewer than 12 hours left: %v", second.NotAfter)
	}
	if err := entry.Rotate(ca.CurrentSerial(api.ChannelRemote), nil); err != nil {
		t.Fatal(err)
	}
	if leafOf(t, fs, entry.File).SerialNumber.Cmp(second.SerialNumber) == 0 {
		t.Fatal("a rotation kept the certificate")
	}
	ctl := &linkca.Link{CA: ca, Name: api.ChannelCTL, File: "/aircreach/.airctl/secrets/channels/ctl.pem", GID: 900}
	if err := ctl.Ensure(); err != nil {
		t.Fatal(err)
	}
	if d := leafOf(t, fs, ctl.File).NotAfter.Sub(clk.Now()); d != 90*24*time.Hour {
		t.Fatalf("client certificate valid for %v", d)
	}
}
