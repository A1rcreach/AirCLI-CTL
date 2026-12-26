package linkca_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"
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

type failOnPathFiles struct {
	*hostfake.Files
	failPath string
	failErr  error
}

func (f *failOnPathFiles) WriteFile(abs string, data []byte, mode uint32, uid, gid int) error {
	if f.failErr != nil && abs == f.failPath {
		return f.failErr
	}
	return f.Files.WriteFile(abs, data, mode, uid, gid)
}

func TestIssueSaveFailureRestoresPreviousBundle(t *testing.T) {
	clk := &hostfake.Clock{}
	clk.Set(time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC))
	baseFS := hostfake.NewFiles("/secrets", "/aircreach/.airctl/secrets/channels")
	fs := &failOnPathFiles{Files: baseFS}
	ca := &linkca.CA{Creds: &hostfake.Creds{}, Files: fs, Clock: clk, IDs: ids.Random{Clock: clk}, Dir: "/secrets/linkca"}
	if err := ca.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	bundlePath := "/aircreach/.airctl/secrets/channels/link.pem"
	first, err := ca.Issue(api.ChannelCTL, bundlePath, 900, false, "")
	if err != nil {
		t.Fatalf("first Issue failed: %v", err)
	}
	origBytes, _, err := baseFS.ReadFile(bundlePath, 1<<20)
	if err != nil {
		t.Fatal(err)
	}

	// Inject failure when saving issued.json during second Issue.
	fs.failPath = ca.IssuedPath()
	fs.failErr = errors.New("injected issued.json write failure")
	if _, err := ca.Issue(api.ChannelCTL, bundlePath, 900, false, ""); err == nil {
		t.Fatal("expected second Issue to fail when save fails")
	}

	afterBytes, _, err := baseFS.ReadFile(bundlePath, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(origBytes, afterBytes) {
		t.Fatal("bundle file was not restored byte-for-byte after save failure")
	}
	if !ca.Valid(api.ChannelCTL, first.Serial) {
		t.Fatal("first serial should remain valid after failed second Issue")
	}
}

type writeThenFailFiles struct {
	*hostfake.Files
	failPath string
	failErr  error
}

// WriteFile persists the file and then reports a failure, mimicking
// fsx.Dir.WriteFile failing on the directory fsync after the rename.
func (f *writeThenFailFiles) WriteFile(abs string, data []byte, mode uint32, uid, gid int) error {
	if err := f.Files.WriteFile(abs, data, mode, uid, gid); err != nil {
		return err
	}
	if f.failErr != nil && abs == f.failPath {
		return f.failErr
	}
	return nil
}

func TestIssueSaveSyncFailureAfterPersistKeepsNewBundle(t *testing.T) {
	clk := &hostfake.Clock{}
	clk.Set(time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC))
	baseFS := hostfake.NewFiles("/secrets", "/aircreach/.airctl/secrets/channels")
	fs := &writeThenFailFiles{Files: baseFS}
	ca := &linkca.CA{Creds: &hostfake.Creds{}, Files: fs, Clock: clk, IDs: ids.Random{Clock: clk}, Dir: "/secrets/linkca"}
	if err := ca.Open(context.Background()); err != nil {
		t.Fatal(err)
	}
	bundlePath := "/aircreach/.airctl/secrets/channels/link.pem"
	first, err := ca.Issue(api.ChannelCTL, bundlePath, 900, false, "")
	if err != nil {
		t.Fatalf("first Issue failed: %v", err)
	}
	origBytes, _, err := baseFS.ReadFile(bundlePath, 1<<20)
	if err != nil {
		t.Fatal(err)
	}

	fs.failPath = ca.IssuedPath()
	fs.failErr = errors.New("injected issued.json directory sync failure")
	second, err := ca.Issue(api.ChannelCTL, bundlePath, 900, false, "")
	if err == nil || !strings.Contains(err.Error(), "injected issued.json directory sync failure") {
		t.Fatalf("expected persisted-but-unsynced error, got %v (rec %+v)", err, second)
	}
	afterBytes, _, err := baseFS.ReadFile(bundlePath, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(origBytes, afterBytes) {
		t.Fatal("new bundle was rolled back although issued.json already records the new certificate")
	}
	if ca.Valid(api.ChannelCTL, first.Serial) {
		t.Fatal("first serial should be revoked by the persisted second record")
	}
	recs, err := ca.Records(api.ChannelCTL)
	if err != nil {
		t.Fatal(err)
	}
	latest := recs[len(recs)-1]
	if !ca.Valid(api.ChannelCTL, latest.Serial) {
		t.Fatal("latest persisted serial should be valid")
	}
	if !bytes.Contains(afterBytes, []byte(latest.Cert)) {
		t.Fatal("bundle on disk does not hold the certificate recorded in issued.json")
	}
}
