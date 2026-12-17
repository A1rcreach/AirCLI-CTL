package linkca_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/linkca"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func newCA(t *testing.T) (*linkca.CA, *hostfake.Files, *hostfake.Clock) {
	t.Helper()
	clk := &hostfake.Clock{}
	clk.Set(time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC))
	fs := hostfake.NewFiles("/secrets", "/aircreach/.airctl/secrets/channels")
	ca := &linkca.CA{Creds: &hostfake.Creds{}, Files: fs, Clock: clk, IDs: ids.Random{Clock: clk}, Dir: "/secrets/linkca"}
	if err := ca.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	return ca, fs, clk
}

func ctlLink(ca *linkca.CA) *linkca.Link {
	return &linkca.Link{CA: ca, Name: api.ChannelCTL, File: "/aircreach/.airctl/secrets/channels/link.pem", GID: 900}
}

// A new certificate revokes every one before it; Valid is false for a
// revoked, an expired, an unknown serial and one of another link; the
// fingerprint is the SHA-256 of the certificate's DER.
func TestIssueValidFingerprint(t *testing.T) {
	ca, _, clk := newCA(t)
	l := ctlLink(ca)
	if err := l.Ensure(); err != nil {
		t.Fatal(err)
	}
	first, _ := ca.Current(api.ChannelCTL)
	if err := l.Rotate(first.Serial, nil); err != nil {
		t.Fatal(err)
	}
	second, _ := ca.Current(api.ChannelCTL)
	if second.Generation != first.Generation+1 || ca.Valid(api.ChannelCTL, first.Serial) || !ca.Valid(api.ChannelCTL, second.Serial) {
		t.Fatalf("first %+v second %+v", first, second)
	}
	if ca.Valid(api.ChannelCTL, "ffff") || ca.Valid(api.ChannelRemote, second.Serial) {
		t.Fatal("an unknown serial or another link's is valid")
	}
	certs, err := ca.ChannelCerts()
	if err != nil || len(certs) != 2 {
		t.Fatalf("certs %v %v", certs, err)
	}
	b, _ := pem.Decode([]byte(second.Cert))
	sum := sha256.Sum256(b.Bytes)
	if certs[1].Fingerprint != hex.EncodeToString(sum[:]) || certs[1].Serial != second.Serial || certs[0].RevokedAt == 0 {
		t.Fatalf("certs %+v", certs)
	}
	clk.Set(time.Unix(second.NotAfter, 0))
	if ca.Valid(api.ChannelCTL, second.Serial) {
		t.Fatal("an expired certificate is valid")
	}
}

// Rotate refuses a stale serial and runs before under its lock: an error
// from before stops it with nothing issued.
func TestRotateExpect(t *testing.T) {
	ca, _, _ := newCA(t)
	l := ctlLink(ca)
	if err := l.Ensure(); err != nil {
		t.Fatal(err)
	}
	cur, _ := ca.Current(api.ChannelCTL)
	if err := l.Rotate("abc", nil); err == nil {
		t.Fatal("a stale serial rotated")
	}
	if err := l.Rotate(cur.Serial, func() error { return context.Canceled }); err == nil {
		t.Fatal("rotated although before failed")
	}
	if now, _ := ca.Current(api.ChannelCTL); now.Serial != cur.Serial {
		t.Fatal("the certificate changed")
	}
}

// The record is cached by file version: a file put back as it was (a
// plan's undo restores the backup) is read again at the next question.
func TestRecordCacheFollowsTheFile(t *testing.T) {
	ca, fs, _ := newCA(t)
	l := ctlLink(ca)
	if err := l.Ensure(); err != nil {
		t.Fatal(err)
	}
	first, _ := ca.Current(api.ChannelCTL)
	saved, _, err := fs.ReadFile(ca.IssuedPath(), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Rotate(first.Serial, nil); err != nil {
		t.Fatal(err)
	}
	if ca.Valid(api.ChannelCTL, first.Serial) {
		t.Fatal("revoked serial valid")
	}
	if err := fs.WriteFile(ca.IssuedPath(), saved, 0o600, 0, 0); err != nil {
		t.Fatal(err)
	}
	if !ca.Valid(api.ChannelCTL, first.Serial) {
		t.Fatal("the restored record is not read again")
	}
}

// The hourly renewal and revocations share Rotate: run together, the
// generations stay consecutive and exactly one certificate is valid.
func TestRotateConcurrent(t *testing.T) {
	ca, _, clk := newCA(t)
	l := ctlLink(ca)
	if err := l.Ensure(); err != nil {
		t.Fatal(err)
	}
	cur, _ := ca.Current(api.ChannelCTL)
	clk.Set(time.Unix(cur.NotAfter, 0).Add(-time.Hour)) // due for renewal
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); _ = l.Ensure() }()
		go func() { defer wg.Done(); _ = l.Rotate(ca.CurrentSerial(api.ChannelCTL), nil) }()
	}
	wg.Wait()
	certs, err := ca.ChannelCerts()
	if err != nil {
		t.Fatal(err)
	}
	valid := 0
	for i, c := range certs {
		if c.Generation != i+1 {
			t.Fatalf("generations %+v", certs)
		}
		if ca.Valid(api.ChannelCTL, c.Serial) {
			valid++
		}
	}
	if valid != 1 {
		t.Fatalf("%d valid certificates", valid)
	}
}
