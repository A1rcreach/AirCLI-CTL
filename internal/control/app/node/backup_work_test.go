package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
)

type fakeHostBackupStreamer struct {
	data     []byte
	err      error
	restored []byte
}

func (f *fakeHostBackupStreamer) StreamBackup(_ context.Context, _ port.HostBackupStreamRequest) (io.ReadCloser, error) {
	if f.err != nil {
		return nil, f.err
	}
	return io.NopCloser(bytes.NewReader(f.data)), nil
}

func (f *fakeHostBackupStreamer) StreamRestore(_ context.Context, _ port.HostRestoreStreamRequest, r io.Reader) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	f.restored = b
	return "ctr-restored", nil
}

type fakeSpokeCodec struct{}

func (fakeSpokeCodec) EncodeHubStream(io.Writer, io.Reader, port.HubEncodeParams) (port.HubEncodeResult, error) {
	return port.HubEncodeResult{}, errors.New("unused")
}
func (fakeSpokeCodec) EncodeServiceStream(w io.Writer, r io.Reader, _ port.ServiceEncodeParams) (port.HubEncodeResult, error) {
	plain, err := io.ReadAll(r)
	if err != nil {
		return port.HubEncodeResult{}, err
	}
	enc := append([]byte("ACBK:"), plain...)
	if _, err := w.Write(enc); err != nil {
		return port.HubEncodeResult{}, err
	}
	sum := sha256.Sum256(enc)
	psum := sha256.Sum256(plain)
	return port.HubEncodeResult{
		HeaderSHA256:     "hdr-sha",
		PayloadSHA256:    hex.EncodeToString(psum[:]),
		CiphertextSHA256: hex.EncodeToString(sum[:]),
		CiphertextBytes:  int64(len(enc)),
	}, nil
}
func (fakeSpokeCodec) DecodeServiceStream(r io.Reader, w io.Writer, _ []byte) (port.ServiceDecodeResult, error) {
	enc, err := io.ReadAll(r)
	if err != nil {
		return port.ServiceDecodeResult{}, err
	}
	if !bytes.HasPrefix(enc, []byte("ACBK:")) {
		return port.ServiceDecodeResult{}, errors.New("not ACBK")
	}
	if _, err := w.Write(bytes.TrimPrefix(enc, []byte("ACBK:"))); err != nil {
		return port.ServiceDecodeResult{}, err
	}
	return port.ServiceDecodeResult{}, nil
}
func (f fakeSpokeCodec) DecodeServiceToTempFile(r io.Reader, key []byte, dir string) (string, error) {
	tmp, err := os.CreateTemp(dir, "acbk-plain-*.tar")
	if err != nil {
		return "", err
	}
	path := tmp.Name()
	if _, err := f.DecodeServiceStream(r, tmp, key); err != nil {
		_ = tmp.Close()
		_ = os.Remove(path)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}
func (fakeSpokeCodec) InspectHeader(io.Reader) (port.ACBKHeader, string, error) {
	return port.ACBKHeader{}, "", errors.New("unused")
}
func (fakeSpokeCodec) VerifyCiphertextStream(io.Reader) (port.ACBKHeader, string, string, int64, error) {
	return port.ACBKHeader{}, "", "", 0, errors.New("unused")
}
func (fakeSpokeCodec) MarshalManifest(m port.ACBKManifest) ([]byte, string, error) {
	b, err := json.Marshal(m)
	sum := sha256.Sum256(b)
	return b, hex.EncodeToString(sum[:]), err
}
func (fakeSpokeCodec) MarshalTombstone(t port.ACBKTombstone) ([]byte, error) {
	return json.Marshal(t)
}
func (fakeSpokeCodec) UnmarshalManifest(b []byte) (port.ACBKManifest, error) {
	var m port.ACBKManifest
	err := json.Unmarshal(b, &m)
	return m, err
}
func (fakeSpokeCodec) UnmarshalTombstone(b []byte) (port.ACBKTombstone, error) {
	var t port.ACBKTombstone
	err := json.Unmarshal(b, &t)
	return t, err
}

type fakeBackupPeer struct {
	SessionPeer
	mu       sync.Mutex
	grant    api.NodeBackupGrantResult
	reports  []api.NodeBackupReportParams
	onReport func(api.NodeBackupReportParams) error
}

func (p *fakeBackupPeer) BackupGrant(_ context.Context, _ api.NodeBackupGrantParams) (api.NodeBackupGrantResult, error) {
	return p.grant, nil
}

func (p *fakeBackupPeer) BackupReport(_ context.Context, params api.NodeBackupReportParams) error {
	p.mu.Lock()
	p.reports = append(p.reports, params)
	cb := p.onReport
	p.mu.Unlock()
	if cb != nil {
		return cb(params)
	}
	return nil
}

func TestSpokeBackupWorkHubRelayAndTempCleanup(t *testing.T) {
	t.Parallel()
	host := &fakeHostBackupStreamer{data: []byte("tar-data-from-spoke")}
	m := &Module{
		Env:           module.Env{Clock: clock.System{}, IDs: ids.Random{Clock: clock.System{}}},
		HostBackup:    host,
		BackupCodec:   fakeSpokeCodec{},
		BackupTempDir: t.TempDir(),
	}

	targetKey := bytes.Repeat([]byte{0x55}, 32)
	var stagedPath string
	var fetchedBytes []byte
	peer := &fakeBackupPeer{
		grant: api.NodeBackupGrantResult{
			RunID:           "run-1",
			SnapshotID:      "snap-1",
			PolicyID:        "pol-1",
			SourceKind:      "host_paths",
			SourceSpecJSON:  `{"paths":["/etc/app"]}`,
			TransferMode:    "hub_relay",
			TargetKeyBase64: base64.StdEncoding.EncodeToString(targetKey),
			InstallationID:  "inst-1",
		},
	}
	peer.onReport = func(rep api.NodeBackupReportParams) error {
		if rep.Phase == "relay_ready" {
			// Simulate Hub pulling the staged temp file via StreamBlob (0x05).
			p, ok := m.lookupRelayFile(rep.RelayToken)
			if !ok {
				return errors.New("relay token not registered")
			}
			stagedPath = p.path
			if st, err := os.Stat(p.path); err == nil && st.Mode().Perm() != 0o600 {
				t.Errorf("expected 0600 mode on relay temp file, got %o", st.Mode().Perm())
			}
			b, err := os.ReadFile(p.path)
			if err != nil {
				return err
			}
			fetchedBytes = b
		}
		return nil
	}

	meta, _ := json.Marshal(dn.BackupRunWorkMeta{RunID: "run-1", SnapshotID: "snap-1", PolicyID: "pol-1", SourceKind: "host_paths", TransferMode: "hub_relay"})
	if err := m.ExecuteBackupWork(context.Background(), peer, "spoke-1", api.NodeWorkItem{
		ID:       "run-1:backup.run:spoke-1",
		Kind:     string(dn.WorkBackupRun),
		JobID:    "run-1",
		MetaJSON: string(meta),
	}); err != nil {
		t.Fatalf("ExecuteBackupWork(hub_relay): %v", err)
	}
	if !bytes.Equal(fetchedBytes, []byte("ACBK:tar-data-from-spoke")) {
		t.Fatalf("unexpected relay bytes: %q", string(fetchedBytes))
	}
	// Temp file MUST be deleted after ExecuteBackupWork finishes.
	if stagedPath != "" {
		if _, err := os.Stat(stagedPath); !os.IsNotExist(err) {
			t.Fatalf("expected relay temp file %q to be cleaned up, stat err=%v", stagedPath, err)
		}
	}

	// Failure / cancel cleanup: if relay_ready report fails, temp file must still be deleted.
	peerFail := &fakeBackupPeer{
		grant: peer.grant,
		onReport: func(rep api.NodeBackupReportParams) error {
			if rep.Phase == "relay_ready" {
				if e, ok := m.lookupRelayFile(rep.RelayToken); ok {
					stagedPath = e.path
				}
				return errors.New("hub cancelled pull")
			}
			return nil
		},
	}
	stagedPath = ""
	if err := m.ExecuteBackupWork(context.Background(), peerFail, "spoke-1", api.NodeWorkItem{
		ID:       "run-1:backup.run:spoke-1",
		Kind:     string(dn.WorkBackupRun),
		JobID:    "run-1",
		MetaJSON: string(meta),
	}); err == nil {
		t.Fatalf("expected ExecuteBackupWork to return error when relay_ready fails")
	}
	if stagedPath != "" {
		if _, err := os.Stat(stagedPath); !os.IsNotExist(err) {
			t.Fatalf("expected relay temp file %q to be cleaned up on failure, stat err=%v", stagedPath, err)
		}
	}

	// Restore via hub_relay: stage pushed ciphertext, run WorkBackupRestore, verify restored bytes and cleanup!
	rPath := t.TempDir() + "/restore-1.acbk"
	if err := os.WriteFile(rPath, []byte("ACBK:restored-tar-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	m.registerRelayFile("restore-1", "restore-1", rPath)

	rPeer := &fakeBackupPeer{
		grant: api.NodeBackupGrantResult{
			RunID:           "restore-1",
			SnapshotID:      "snap-1",
			SourceKind:      "host_paths",
			TransferMode:    "hub_relay",
			TargetKeyBase64: base64.StdEncoding.EncodeToString(targetKey),
		},
	}
	rMeta, _ := json.Marshal(dn.BackupRestoreWorkMeta{RestoreID: "restore-1", SnapshotID: "snap-1", SourceKind: "host_paths", TransferMode: "hub_relay", RelayToken: "restore-1"})
	if err := m.ExecuteBackupWork(context.Background(), rPeer, "spoke-1", api.NodeWorkItem{
		ID:       "restore-1:backup.restore:spoke-1",
		Kind:     string(dn.WorkBackupRestore),
		JobID:    "restore-1",
		MetaJSON: string(rMeta),
	}); err != nil {
		t.Fatalf("ExecuteBackupWork(hub_relay restore): %v", err)
	}
	if !bytes.Equal(host.restored, []byte("restored-tar-bytes")) {
		t.Fatalf("unexpected restored payload: %q", string(host.restored))
	}
	if _, err := os.Stat(rPath); !os.IsNotExist(err) {
		t.Fatalf("expected restore relay temp file %q to be cleaned up, stat err=%v", rPath, err)
	}
}

type countingHostBackupStreamer struct {
	restoreCalls int
}

func (c *countingHostBackupStreamer) StreamBackup(_ context.Context, _ port.HostBackupStreamRequest) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(nil)), nil
}

func (c *countingHostBackupStreamer) StreamRestore(_ context.Context, _ port.HostRestoreStreamRequest, r io.Reader) (string, error) {
	c.restoreCalls++
	_, _ = io.Copy(io.Discard, r)
	return "", nil
}

func TestSpokeRestoreRejectsTamperedBeforeHostWrite(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// Plant an orphan temp file to verify startup GC in dedicated BackupTempDir.
	orphan := filepath.Join(dir, "acbk-relay-orphan.tmp")
	if err := os.WriteFile(orphan, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	codec := partialFailBackupCodec{err: errors.New("acbk: trailing AEAD tag mismatch")}
	host := &countingHostBackupStreamer{}
	m := &Module{
		BackupCodec:   codec,
		HostBackup:    host,
		BackupTempDir: dir,
	}

	// Verify registerRelayFile overwrites remove previous file.
	prev := filepath.Join(dir, "prev.tmp")
	next := filepath.Join(dir, "next.tmp")
	_ = os.WriteFile(prev, []byte("1"), 0o600)
	_ = os.WriteFile(next, []byte("2"), 0o600)
	m.registerRelayFile("tok-dup", "job-1", prev)
	m.registerRelayFile("tok-dup", "job-1", next)
	if _, err := os.Stat(prev); !os.IsNotExist(err) {
		t.Fatalf("expected overwritten relay file %s to be deleted", prev)
	}
	_ = os.Remove(next)

	key := bytes.Repeat([]byte{0x55}, 32)
	tampered := []byte("tampered-acbk-stream")

	// Stage via backupTempDir (which also runs one-time orphan GC).
	tmpDir, err := m.backupTempDir()
	if err != nil {
		t.Fatalf("backupTempDir: %v", err)
	}
	staged := filepath.Join(tmpDir, "staged-tamper.acbk")
	if err := os.WriteFile(staged, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("expected startup GC to remove orphan %s", orphan)
	}

	m.registerRelayFile("tok-tamper", "restore-tamper", staged)
	peer := &fakeBackupPeer{
		grant: api.NodeBackupGrantResult{
			RunID:           "restore-tamper",
			SnapshotID:      "snap-1",
			SourceKind:      "host_paths",
			TransferMode:    "hub_relay",
			TargetKeyBase64: base64.StdEncoding.EncodeToString(key),
		},
	}
	rMeta, _ := json.Marshal(dn.BackupRestoreWorkMeta{
		RestoreID: "restore-tamper", SnapshotID: "snap-1", SourceKind: "host_paths",
		TransferMode: "hub_relay", RelayToken: "tok-tamper",
	})
	if err := m.ExecuteBackupWork(context.Background(), peer, "spoke-1", api.NodeWorkItem{
		ID: "w-tamper", Kind: string(dn.WorkBackupRestore), JobID: "restore-tamper", MetaJSON: string(rMeta),
	}); err == nil {
		t.Fatal("expected tampered ACBK restore to fail")
	}
	if host.restoreCalls != 0 {
		t.Fatalf("StreamRestore must not be called on tampered ACBK; calls=%d", host.restoreCalls)
	}
}

type partialFailBackupCodec struct {
	fakeSpokeCodec
	err error
}

func (c partialFailBackupCodec) DecodeServiceToTempFile(r io.Reader, key []byte, dir string) (string, error) {
	tmp, err := os.CreateTemp(dir, "acbk-plain-*.tar")
	if err != nil {
		return "", err
	}
	path := tmp.Name()
	_, derr := c.DecodeServiceStream(r, tmp, key)
	_ = tmp.Close()
	if derr != nil {
		_ = os.Remove(path)
		return "", derr
	}
	return path, nil
}

func (c partialFailBackupCodec) DecodeServiceStream(r io.Reader, w io.Writer, _ []byte) (port.ServiceDecodeResult, error) {
	_, _ = io.Copy(io.Discard, r)
	_, _ = w.Write([]byte("partial-plaintext-before-tag-failure"))
	return port.ServiceDecodeResult{}, c.err
}

func TestBackupTempDirFailsFastWhenUnconfigured(t *testing.T) {
	t.Parallel()
	m := &Module{}
	if dir, err := m.backupTempDir(); err == nil || dir != "" {
		t.Fatalf("backupTempDir() = (%q, %v), want error and empty dir", dir, err)
	}
}

type nonAtomicFactory struct {
	store port.BlobStore
	opens int
}

func (f *nonAtomicFactory) Open(context.Context, dbackup.Target, []byte) (port.BlobStore, error) {
	f.opens++
	return f.store, nil
}

type nonAtomicStore struct {
	port.BlobStore
	puts int
}

func (s *nonAtomicStore) Capabilities() port.BlobCapabilities {
	return port.BlobCapabilities{AtomicCreateOnly: false}
}

func (s *nonAtomicStore) PutStream(ctx context.Context, key string, r io.Reader, opts port.PutOptions) (port.ObjectMeta, error) {
	s.puts++
	return s.BlobStore.PutStream(ctx, key, r, opts)
}

func TestSpokeDirectBackupRejectsNonAtomicCreateOnlyBeforeUpload(t *testing.T) {
	t.Parallel()
	inner := backupkit.NewMemBlobStore()
	store := &nonAtomicStore{BlobStore: inner}
	factory := &nonAtomicFactory{store: store}
	host := &fakeHostBackupStreamer{data: []byte("tar-data")}
	m := &Module{
		Env:         module.Env{Clock: clock.System{}, IDs: ids.Random{Clock: clock.System{}}},
		HostBackup:  host,
		BackupCodec: fakeSpokeCodec{},
		BackupBlobs: factory,
	}
	targetKey := bytes.Repeat([]byte{0x55}, 32)
	peer := &fakeBackupPeer{
		grant: api.NodeBackupGrantResult{
			RunID:                   "run-direct",
			SnapshotID:              "snap-1",
			PolicyID:                "pol-1",
			SourceKind:              "host_paths",
			SourceSpecJSON:          `{"paths":["/etc/app"]}`,
			TransferMode:            "direct",
			TargetKind:              "sftp",
			TargetConditionalCreate: "required",
			TargetKeyBase64:         base64.StdEncoding.EncodeToString(targetKey),
			InstallationID:          "inst-1",
			ObjectKey:               "p/snap.acbk",
			ManifestKey:             "p/snap.manifest.json",
		},
	}
	meta, _ := json.Marshal(dn.BackupRunWorkMeta{RunID: "run-direct", SnapshotID: "snap-1", PolicyID: "pol-1", SourceKind: "host_paths", TransferMode: "direct"})
	err := m.ExecuteBackupWork(context.Background(), peer, "spoke-1", api.NodeWorkItem{
		ID: "run-direct:backup.run:spoke-1", Kind: string(dn.WorkBackupRun), JobID: "run-direct", MetaJSON: string(meta),
	})
	if !errors.Is(err, port.ErrBlobPermanent) {
		t.Fatalf("ExecuteBackupWork = %v, want ErrBlobPermanent", err)
	}
	if store.puts != 0 {
		t.Fatalf("PutStream called %d times, want 0", store.puts)
	}
	if len(peer.reports) != 1 || peer.reports[0].Phase != "failed" || peer.reports[0].ErrorCode != "upload_failed" {
		t.Fatalf("reports = %+v, want one failed upload_failed report", peer.reports)
	}
}
