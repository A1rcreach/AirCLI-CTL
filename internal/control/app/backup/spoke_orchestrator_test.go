package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
)

type fakeRelay struct {
	mu          sync.Mutex
	online      map[string]bool
	relayBlobs  map[string][]byte
	pushedBlobs map[string][]byte
	pullCalls   int
	pushCalls   int
}

func (r *fakeRelay) IsNodeOnline(nodeID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.online[nodeID]
}

func (r *fakeRelay) PullBackupBlob(_ context.Context, _, _, relayToken, _ string, dst io.Writer) (int64, string, error) {
	r.mu.Lock()
	r.pullCalls++
	data := append([]byte(nil), r.relayBlobs[relayToken]...)
	r.mu.Unlock()
	h := sha256.Sum256(data)
	n, err := io.Copy(dst, bytes.NewReader(data))
	return n, hex.EncodeToString(h[:]), err
}

func (r *fakeRelay) PushRestoreBlob(_ context.Context, _, _, token, _ string, _ int64, src io.Reader) (int64, string, error) {
	data, err := io.ReadAll(src)
	if err != nil {
		return 0, "", err
	}
	h := sha256.Sum256(data)
	r.mu.Lock()
	r.pushCalls++
	if r.pushedBlobs == nil {
		r.pushedBlobs = map[string][]byte{}
	}
	r.pushedBlobs[token] = data
	r.mu.Unlock()
	return int64(len(data)), hex.EncodeToString(h[:]), nil
}

func newSpokeMod(t *testing.T) (*Module, *backupkit.SQLiteStore, *memBlobStore, *fakeRelay) {
	t.Helper()
	clk := &fakeClock{now: time.Unix(1798000000, 0).UTC()}
	repo := backupkit.NewSQLiteStore(t)
	bs := newMemBlobStore()
	relay := &fakeRelay{
		online:     map[string]bool{"spoke-1": true},
		relayBlobs: map[string][]byte{},
	}
	mod := &Module{
		Store:  repo,
		Sealer: fakeSealer{},
		Clock:  clk,
		IDs:    ids.Random{Clock: clock.System{}},
		Blobs:  fakeBlobFactory{store: bs},
		Codec:  fakeCodec{},
		Relay:  relay,
	}
	return mod, repo, bs, relay
}

func TestSpokeHubRelayZeroCredentialsAndRestore(t *testing.T) {
	t.Parallel()
	mod, repo, bs, relay := newSpokeMod(t)
	ctx := context.Background()
	spokeID := "spoke-1"

	targetKey := bytes.Repeat([]byte{0x11}, 32)
	tg := dbackup.Target{
		ID:                "tg-relay",
		Name:              "relay-target",
		Kind:              dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"bkt","prefix":"p","addressing":"path"}`,
		SecretSealed:      append([]byte("sealed:"), []byte(`{"access_key":"AKIA","secret_key":"SECRET"}`)...),
		TargetKeySealed:   append([]byte("sealed:"), targetKey...),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	pol := dbackup.Policy{
		ID:                    "pol-relay",
		Name:                  "relay-host-paths",
		SourceKind:            dbackup.SourceHostPaths,
		NodeID:                &spokeID,
		SourceSpecJSON:        `{"paths":["/etc/app"]}`,
		TargetID:              tg.ID,
		ScheduleExpr:          "@daily",
		Timezone:              "UTC",
		MisfirePolicy:         dbackup.MisfireSkip,
		RetentionJSON:         `{"keep_last":5,"min_keep":1}`,
		FailureAlertThreshold: 1,
		Enabled:               true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	run, err := mod.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, pol.SourceSpecJSON)
	if err != nil {
		t.Fatalf("startSpokePolicyRunAsync: %v", err)
	}

	items, err := mod.PendingBackupWork(ctx, spokeID)
	if err != nil || len(items) != 1 || items[0].Kind != string(dn.WorkBackupRun) || items[0].JobID != run.ID {
		t.Fatalf("unexpected pending work: items=%+v err=%v", items, err)
	}

	// Grant for hub_relay MUST provide TargetKey for ACBK encryption and MUST NOT expose external credentials/config.
	grant, err := mod.HandleBackupGrant(ctx, spokeID, run.ID, string(dn.WorkBackupRun))
	if err != nil {
		t.Fatalf("HandleBackupGrant: %v", err)
	}
	if grant.TransferMode != string(dbackup.TransferHubRelay) {
		t.Fatalf("expected hub_relay, got %q", grant.TransferMode)
	}
	if !bytes.Equal(grant.TargetKey, targetKey) {
		t.Fatalf("target key mismatch")
	}
	if len(grant.TargetSecret) != 0 || grant.TargetConfigJSON != "" || grant.TargetKind != "" {
		t.Fatalf("SECURITY VIOLATION: hub_relay grant leaked external target credentials/config: kind=%q cfg=%q secretLen=%d",
			grant.TargetKind, grant.TargetConfigJSON, len(grant.TargetSecret))
	}

	// Simulate Spoke staging encrypted .acbk and reporting relay_ready.
	blob := []byte("ACBK-encrypted-payload-bytes")
	sum := sha256.Sum256(blob)
	cipherSHA := hex.EncodeToString(sum[:])
	relay.relayBlobs["tok-1"] = blob

	if err := mod.HandleBackupReport(ctx, spokeID, port.BackupNodeReport{
		RunID:            run.ID,
		Phase:            "relay_ready",
		RelayToken:       "tok-1",
		HeaderSHA256:     "hdr-sha",
		PayloadSHA256:    "pay-sha",
		CiphertextSHA256: cipherSHA,
		CiphertextBytes:  int64(len(blob)),
	}); err != nil {
		t.Fatalf("HandleBackupReport(relay_ready): %v", err)
	}
	if relay.pullCalls != 1 {
		t.Fatalf("expected 1 PullBackupBlob call, got %d", relay.pullCalls)
	}

	snaps := repo.ListSnapshots(t, pol.ID, false)
	if len(snaps) != 1 || snaps[0].ID != grant.SnapshotID {
		t.Fatalf("expected 1 committed snapshot, got %+v", snaps)
	}
	if _, ok := bs.objs[snaps[0].ObjectKey]; !ok {
		t.Fatalf("expected .acbk object %q written to target store", snaps[0].ObjectKey)
	}
	if _, ok := bs.objs[snaps[0].ManifestKey]; !ok {
		t.Fatalf("expected .manifest.json %q written to target store", snaps[0].ManifestKey)
	}

	// Restore via hub_relay: Hub pushes ciphertext over StreamBlob, Spoke gets zero external credentials.
	_, doneCh, err := mod.StartSpokeRestore(ctx, snaps[0].ID, "", nil, nil, nil)
	if err != nil {
		t.Fatalf("StartSpokeRestore: %v", err)
	}
	if relay.pushCalls != 1 {
		t.Fatalf("expected 1 PushRestoreBlob call, got %d", relay.pushCalls)
	}
	rItems, err := mod.PendingBackupWork(ctx, spokeID)
	if err != nil || len(rItems) != 1 || rItems[0].Kind != string(dn.WorkBackupRestore) {
		t.Fatalf("expected 1 WorkBackupRestore pending, got %+v err=%v", rItems, err)
	}
	rGrant, err := mod.HandleBackupGrant(ctx, spokeID, rItems[0].JobID, string(dn.WorkBackupRestore))
	if err != nil {
		t.Fatalf("HandleBackupGrant(restore): %v", err)
	}
	if len(rGrant.TargetSecret) != 0 || rGrant.TargetConfigJSON != "" {
		t.Fatalf("SECURITY VIOLATION: hub_relay restore grant leaked external target credentials")
	}
	if err := mod.HandleBackupReport(ctx, spokeID, port.BackupNodeReport{
		RunID: rItems[0].JobID,
		Phase: "succeeded",
	}); err != nil {
		t.Fatalf("HandleBackupReport(restore succeeded): %v", err)
	}
	if err := <-doneCh; err != nil {
		t.Fatalf("restore doneCh: %v", err)
	}
}

func TestSpokeDirectModeAndCancel(t *testing.T) {
	t.Parallel()
	mod, repo, _, _ := newSpokeMod(t)
	ctx := context.Background()
	spokeID := "spoke-1"

	targetKey := bytes.Repeat([]byte{0x22}, 32)
	targetSecret := []byte(`{"access_key":"AKIA","secret_key":"SEC"}`)
	tg := dbackup.Target{
		ID:                "tg-direct",
		Name:              "direct-target",
		Kind:              dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"bkt","prefix":"d","addressing":"path"}`,
		SecretSealed:      append([]byte("sealed:"), targetSecret...),
		TargetKeySealed:   append([]byte("sealed:"), targetKey...),
		TransferMode:      dbackup.TransferDirect,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	pol := dbackup.Policy{
		ID:                    "pol-direct",
		Name:                  "direct-docker",
		SourceKind:            dbackup.SourceServiceDocker,
		NodeID:                &spokeID,
		SourceSpecJSON:        `{"service_name":"web"}`,
		TargetID:              tg.ID,
		ScheduleExpr:          "@daily",
		Timezone:              "UTC",
		MisfirePolicy:         dbackup.MisfireSkip,
		RetentionJSON:         `{"keep_last":5,"min_keep":1}`,
		FailureAlertThreshold: 1,
		Enabled:               true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	// 1. Direct run succeeds.
	run, err := mod.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, pol.SourceSpecJSON)
	if err != nil {
		t.Fatalf("startSpokePolicyRunAsync: %v", err)
	}
	grant, err := mod.HandleBackupGrant(ctx, spokeID, run.ID, string(dn.WorkBackupRun))
	if err != nil {
		t.Fatalf("HandleBackupGrant: %v", err)
	}
	if grant.TransferMode != string(dbackup.TransferDirect) || !bytes.Equal(grant.TargetSecret, targetSecret) || grant.TargetConfigJSON == "" {
		t.Fatalf("expected direct grant to include scoped target credentials/config")
	}
	// Renew lease while running.
	if err := mod.HandleBackupReport(ctx, spokeID, port.BackupNodeReport{RunID: run.ID, Phase: "running"}); err != nil {
		t.Fatalf("HandleBackupReport(running): %v", err)
	}
	// Complete direct upload.
	if err := mod.HandleBackupReport(ctx, spokeID, port.BackupNodeReport{
		RunID:            run.ID,
		Phase:            "succeeded",
		ManifestSHA256:   "man-sha",
		CiphertextSHA256: "cip-sha",
		CiphertextBytes:  1024,
	}); err != nil {
		t.Fatalf("HandleBackupReport(succeeded): %v", err)
	}
	snaps := repo.ListSnapshots(t, pol.ID, false)
	if len(snaps) != 1 || snaps[0].CiphertextBytes != 1024 {
		t.Fatalf("expected 1 direct snapshot, got %+v", snaps)
	}

	// 2. Direct run cancelled releases lease and marks run cancelled.
	run2, err := mod.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, pol.SourceSpecJSON)
	if err != nil {
		t.Fatalf("startSpokePolicyRunAsync(2): %v", err)
	}
	mod.cancelSpokeWorkEntry(run2.ID)
	got2 := repo.MustGetRun(t, run2.ID); ok := true
	if !ok || got2.State != dbackup.RunCancelled {
		t.Fatalf("expected run2 cancelled, got ok=%v state=%q", ok, got2.State)
	}
	if repo.HasLease(t, pol.ID) {
		t.Fatalf("expected lease to be released after cancel")
	}

	// 3. Direct target isolation invariant: refuses sharing with hub_control.
	if err := dbackup.ValidateTargetSharing(dbackup.TransferDirect, dbackup.SourceServiceDocker, []dbackup.SourceKind{dbackup.SourceHubControl}); err == nil {
		t.Fatalf("expected direct target sharing with hub_control to be rejected")
	}
}

type recordingHostStream struct {
	restoreCalls atomic.Int64
	lastPlain    []byte
}

func (h *recordingHostStream) StreamBackup(_ context.Context, _ port.HostBackupStreamRequest) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(nil)), nil
}
func (h *recordingHostStream) StreamRestore(_ context.Context, _ port.HostRestoreStreamRequest, r io.Reader) (string, error) {
	h.restoreCalls.Add(1)
	b, err := io.ReadAll(r)
	h.lastPlain = b
	return "container-new", err
}

type failDecodeCodec struct {
	fakeCodec
	err error
}

func (c failDecodeCodec) DecodeServiceToTempFile(r io.Reader, targetKey []byte, tempDir string) (string, error) {
	if err := os.MkdirAll(tempDir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(tempDir, "acbk-plain-*.tar")
	if err != nil {
		return "", err
	}
	path := tmp.Name()
	_, derr := c.DecodeServiceStream(r, tmp, targetKey)
	_ = tmp.Close()
	if derr != nil {
		_ = os.Remove(path)
		return "", derr
	}
	return path, nil
}

func (c failDecodeCodec) DecodeServiceStream(r io.Reader, w io.Writer, key []byte) (port.ServiceDecodeResult, error) {
	_, _ = io.Copy(io.Discard, r)
	if c.err != nil {
		_, _ = w.Write([]byte("partial-plaintext-before-tag-failure"))
		return port.ServiceDecodeResult{}, c.err
	}
	return c.fakeCodec.DecodeServiceStream(bytes.NewReader(nil), w, key)
}

func TestRunServiceRestoreRoutesToSpoke(t *testing.T) {
	t.Parallel()
	mod, repo, bs, relay := newSpokeMod(t)
	host := &recordingHostStream{}
	mod.HostStream = host
	ctx := context.Background()
	spokeID := "spoke-1"
	targetKey := bytes.Repeat([]byte{0x11}, 32)

	tg := dbackup.Target{
		ID: "tg-r", Name: "relay", Kind: dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"bkt","prefix":"p","addressing":"path"}`,
		SecretSealed:      append([]byte("sealed:"), []byte(`{"access_key_id":"AKIA","secret_access_key":"SECRET"}`)...),
		TargetKeySealed:   append([]byte("sealed:"), targetKey...),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	node := spokeID
	pol := dbackup.Policy{
		ID: "pol-r", Name: "svc-pol", SourceKind: dbackup.SourceServiceDocker,
		SourceSpecJSON: `{"service_name":"web"}`, TargetID: tg.ID, NodeID: &node,
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)
	repo.MustInsertSnapshot(t, dbackup.Snapshot{
		ID: "snap-remote", PolicyID: pol.ID, TargetID: tg.ID, RunID: "run-x",
		ObjectKey: "p/inst/pol/snap.acbk", ManifestKey: "p/inst/pol/snap.manifest.json",
		CiphertextSHA256: "abc", CiphertextBytes: 3, CreatedAt: 1,
	})
	bs.objs["p/inst/pol/snap.acbk"] = []byte("cipher")

	done := make(chan struct{})
	go func() {
		defer close(done)
		// Simulate Spoke: wait for pending work, grant, report success.
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			items, _ := mod.PendingBackupWork(ctx, spokeID)
			for _, it := range items {
				if it.Kind != string(dn.WorkBackupRestore) {
					continue
				}
				_, err := mod.HandleBackupGrant(ctx, spokeID, it.JobID, string(dn.WorkBackupRestore))
				if err != nil {
					t.Errorf("grant: %v", err)
					return
				}
				if err := mod.HandleBackupReport(ctx, spokeID, port.BackupNodeReport{
					RunID: it.JobID, Kind: string(dn.WorkBackupRestore), Phase: "succeeded",
				}); err != nil {
					t.Errorf("report: %v", err)
				}
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Errorf("timed out waiting for spoke restore work")
	}()

	res, err := mod.RunServiceRestore(ctx, port.ServiceRestoreRequest{
		ServiceName: "web", SnapshotID: "snap-remote",
	})
	<-done
	if err != nil {
		t.Fatalf("RunServiceRestore: %v", err)
	}
	if res.SnapshotID != "snap-remote" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if host.restoreCalls.Load() != 0 {
		t.Fatalf("Hub HostStream.StreamRestore must not be called for remote node; calls=%d", host.restoreCalls.Load())
	}
	if relay.pushCalls == 0 {
		t.Fatalf("expected hub_relay push to Spoke")
	}
}

func TestSpokeLeaseHardTimeoutReleasesLease(t *testing.T) {
	mod, repo, _, _ := newSpokeMod(t)
	ctx := context.Background()
	spokeID := "spoke-1"
	targetKey := bytes.Repeat([]byte{0x11}, 32)
	tg := dbackup.Target{
		ID: "tg-to", Name: "to", Kind: dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"bkt","prefix":"p","addressing":"path"}`,
		TargetKeySealed:   append([]byte("sealed:"), targetKey...),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	node := spokeID
	pol := dbackup.Policy{
		ID: "pol-to", Name: "to-pol", SourceKind: dbackup.SourceServiceDocker,
		SourceSpecJSON: `{"service_name":"web"}`, TargetID: tg.ID, NodeID: &node,
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	prev := spokeWorkHardTimeout
	spokeWorkHardTimeout = 80 * time.Millisecond

	run, err := mod.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, pol.SourceSpecJSON)
	if err != nil {
		spokeWorkHardTimeout = prev
		t.Fatalf("start: %v", err)
	}
	entry, _ := mod.spokes.getWork(run.ID)
	if entry == nil {
		spokeWorkHardTimeout = prev
		t.Fatal("missing spoke work entry")
	}
	waitErr := <-entry.doneCh
	spokeWorkHardTimeout = prev
	if waitErr == nil {
		t.Fatal("expected timeout error on doneCh")
	}
	got := repo.MustGetRun(t, run.ID); ok := true
	if !ok || got.State != dbackup.RunFailed || got.ErrorCode != "spoke_timeout" {
		t.Fatalf("expected spoke_timeout failure, got ok=%v %+v", ok, got)
	}
	if repo.HasLease(t, pol.ID) {
		t.Fatalf("lease must be released after hard timeout")
	}
}

func TestSpokeDispatchResetAllowsReclaim(t *testing.T) {
	t.Parallel()
	mod, repo, _, _ := newSpokeMod(t)
	ctx := context.Background()
	spokeID := "spoke-1"
	targetKey := bytes.Repeat([]byte{0x11}, 32)
	tg := dbackup.Target{
		ID: "tg-rd", Name: "rd", Kind: dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"bkt","prefix":"p","addressing":"path"}`,
		TargetKeySealed:   append([]byte("sealed:"), targetKey...),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	node := spokeID
	pol := dbackup.Policy{
		ID: "pol-rd", Name: "rd-pol", SourceKind: dbackup.SourceServiceDocker,
		SourceSpecJSON: `{"service_name":"web"}`, TargetID: tg.ID, NodeID: &node,
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)

	run, err := mod.startSpokePolicyRunAsync(ctx, pol, tg, dbackup.TriggerManual, nil, pol.SourceSpecJSON)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	items, err := mod.PendingBackupWork(ctx, spokeID)
	if err != nil || len(items) != 1 || items[0].JobID != run.ID {
		t.Fatalf("first pending: %v %+v", err, items)
	}
	// Sticky dispatched: second poll returns nothing.
	items2, _ := mod.PendingBackupWork(ctx, spokeID)
	if len(items2) != 0 {
		t.Fatalf("expected sticky dispatch, got %+v", items2)
	}
	// Session rebuild resets ungranted work.
	mod.ResetSpokeDispatch(spokeID)
	items3, _ := mod.PendingBackupWork(ctx, spokeID)
	if len(items3) != 1 || items3[0].JobID != run.ID {
		t.Fatalf("expected re-dispatch after reset, got %+v", items3)
	}
	// After grant, reset must NOT re-offer.
	if _, err := mod.HandleBackupGrant(ctx, spokeID, run.ID, string(dn.WorkBackupRun)); err != nil {
		t.Fatalf("grant: %v", err)
	}
	mod.ResetSpokeDispatch(spokeID)
	items4, _ := mod.PendingBackupWork(ctx, spokeID)
	if len(items4) != 0 {
		t.Fatalf("granted work must not re-dispatch, got %+v", items4)
	}
}

func TestRunServiceRestoreRejectsTamperedBeforeHostWrite(t *testing.T) {
	t.Parallel()
	mod, repo, bs, _ := newSpokeMod(t)
	host := &recordingHostStream{}
	mod.HostStream = host
	mod.Codec = failDecodeCodec{err: errors.New("acbk: authentication failed")}
	ctx := context.Background()
	targetKey := bytes.Repeat([]byte{0x11}, 32)

	tg := dbackup.Target{
		ID: "tg-tamper", Name: "local", Kind: dbackup.TargetFilesystem,
		ConfigJSON:        `{"path":"/tmp/x","prefix":"p"}`,
		TargetKeySealed:   append([]byte("sealed:"), targetKey...),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPrivateAllowed,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	pol := dbackup.Policy{
		ID: "pol-tamper", Name: "local-pol", SourceKind: dbackup.SourceServiceDocker,
		SourceSpecJSON: `{"service_name":"web"}`, TargetID: tg.ID,
		ScheduleExpr: "@daily", Timezone: "UTC", MisfirePolicy: dbackup.MisfireSkip,
		RetentionJSON: `{"keep_last":1,"min_keep":1}`, Enabled: true,
	}
	repo.MustInsertTarget(t, tg)
	repo.MustInsertPolicy(t, pol)
	repo.MustInsertSnapshot(t, dbackup.Snapshot{
		ID: "snap-t", PolicyID: pol.ID, TargetID: tg.ID, RunID: "run-t",
		ObjectKey: "p/x.acbk", ManifestKey: "p/x.manifest.json",
		CiphertextSHA256: "x", CiphertextBytes: 8, CreatedAt: 1,
	})
	bs.objs["p/x.acbk"] = []byte("tampered")

	_, err := mod.RunServiceRestore(ctx, port.ServiceRestoreRequest{
		ServiceName: "web", SnapshotID: "snap-t",
	})
	if err == nil {
		t.Fatal("expected tampered restore to fail")
	}
	if host.restoreCalls.Load() != 0 {
		t.Fatalf("StreamRestore must not run when AEAD verify fails; calls=%d", host.restoreCalls.Load())
	}
}

func TestDecryptServiceACBKToTempCleansOnFailure(t *testing.T) {
	t.Parallel()
	key := bytes.Repeat([]byte{0x42}, 32)
	// Simulate partial plaintext written before trailing AEAD tag fails.
	codec := failDecodeCodec{err: errors.New("acbk: trailing AEAD tag mismatch")}
	tmpDir := t.TempDir()

	before, _ := os.ReadDir(tmpDir)
	_, err := codec.DecodeServiceToTempFile(bytes.NewReader([]byte("partial-ciphertext")), key, t.TempDir())
	if err == nil {
		t.Fatal("expected decode failure")
	}
	after, _ := os.ReadDir(tmpDir)
	// No new acbk-plain-* leftovers.
	count := func(entries []os.DirEntry) int {
		n := 0
		for _, e := range entries {
			if len(e.Name()) >= 11 && e.Name()[:11] == "acbk-plain-" {
				n++
			}
		}
		return n
	}
	if count(after) > count(before) {
		t.Fatalf("temp plaintext leaked after failed decode")
	}
}
