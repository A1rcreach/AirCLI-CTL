package backup

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	dnode "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/backupkit"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/leak"
)

// TestConcurrencyMultiSpokeReportsAndLeaseContention exercises concurrent
// multi-Spoke PendingBackupWork / HandleBackupGrant / HandleBackupReport calls
// alongside lease contention against a real SQLite store.
func TestConcurrencyMultiSpokeReportsAndLeaseContention(t *testing.T) {
	t.Parallel()
	leak.Check(t)
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC))
	repo := backupkit.NewSQLiteStore(t)
	bs := newMemBlobStore()

	targetKey := bytes.Repeat([]byte{0x42}, 32)
	tg := dbackup.Target{
		ID:                "tg-conc",
		Name:              "conc-target",
		Kind:              dbackup.TargetS3,
		ConfigJSON:        `{"endpoint":"https://s3.example.com","region":"us-east-1","bucket":"bkt","prefix":"p","addressing":"path"}`,
		SecretSealed:      sealTargetSecret("tg-conc", []byte(`{"access_key":"AKIA","secret_key":"SEC"}`)),
		TargetKeySealed:   sealTargetKey("tg-conc", targetKey),
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPublic,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		Enabled:           true,
	}
	repo.MustInsertTarget(t, tg)

	mod := &Module{
		Store:    repo,
		Clock:    clk,
		IDs:      ids.Random{Clock: clk},
		Sealer:   &hostfake.Sealer{},
		Blobs:    fakeBlobFactory{store: bs},
		Codec:    fakeCodec{},
		RecCodec: fakeRecCodec{},
		TempDir:  t.TempDir(),
		spokes:   spokeRegistry{work: map[string]spokeWork{}},
	}
	defer mod.Stop()

	for i := range concWorkers {
		polID := fmt.Sprintf("pol-c-%d", i)
		spokeID := fmt.Sprintf("spoke-%d", i)
		repo.MustInsertPolicy(t, dbackup.Policy{
			ID:                    polID,
			Name:                  polID,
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
		})
	}

	var startBarrier sync.WaitGroup
	startBarrier.Add(1)
	var wg sync.WaitGroup
	var leaseWins atomic.Int64

	for i := range concWorkers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			startBarrier.Wait()
			spokeID := fmt.Sprintf("spoke-%d", idx)
			polID := fmt.Sprintf("pol-c-%d", idx)

			for r := range concRounds {
				tok := fmt.Sprintf("tok-%d-%d", idx, r)
				runID := fmt.Sprintf("run-%d-%d", idx, r)
				pol0 := "pol-c-0"
				now := clk.Now().Unix()
				var acquired bool
				if err := repo.Write(ctx, func(tx port.BackupRepo) error {
					if err := tx.InsertBackupRun(dbackup.Run{
						ID:          runID,
						PolicyID:    &pol0,
						PolicyName:  pol0,
						TriggerKind: dbackup.TriggerManual,
						State:       dbackup.RunRunning,
						StartedAt:   &now,
						CreatedAt:   now,
					}); err != nil {
						return err
					}
					var err error
					acquired, err = tx.AcquireBackupLease(dbackup.Lease{
						PolicyID:    pol0,
						RunID:       runID,
						LeaseToken:  tok,
						LeasedUntil: now + 60,
					})
					return err
				}); err == nil && acquired {
					leaseWins.Add(1)
					_ = repo.Write(ctx, func(tx port.BackupRepo) error {
						return tx.ReleaseBackupLease("pol-c-0", tok)
					})
				}

				mod.spokes.mu.Lock()
				mod.spokes.work[runID] = &workEntry[backupWork]{
					id:     runID,
					nodeID: spokeID,
					ctx:    ctx,
					payload: backupWork{
						policy: dbackup.Policy{ID: polID, TargetID: tg.ID},
						target: tg,
						run:    dbackup.Run{ID: runID, PolicyID: &polID, LeaseToken: tok},
					},
				}
				mod.spokes.mu.Unlock()

				_, _ = mod.PendingBackupWork(ctx, spokeID)
				_, _ = mod.HandleBackupGrant(ctx, spokeID, runID, string(dnode.WorkBackupRun))
				_ = mod.HandleBackupReport(ctx, spokeID, port.BackupNodeReport{
					RunID: runID,
					Kind:  string(dnode.WorkBackupRun),
					Phase: "progress",
				})
				mod.spokes.mu.Lock()
				delete(mod.spokes.work, runID)
				mod.spokes.mu.Unlock()
			}
		}(i)
	}

	startBarrier.Done()
	wg.Wait()

	if leaseWins.Load() == 0 {
		t.Fatal("expected at least one policy lease acquisition during contention")
	}
}

// TestConcurrencyRunStartCancelAndStop exercises concurrent trackInflightStart,
// cancel dispatch, and Stop convergence with zero leaked goroutines.
func TestConcurrencyRunStartCancelAndStop(t *testing.T) {
	t.Parallel()
	leak.Check(t)
	clk := hostfake.NewClock(time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC))
	repo := backupkit.NewSQLiteStore(t)

	for round := range concRounds {
		mod := &Module{
			Store:   repo,
			Clock:   clk,
			IDs:     ids.Random{Clock: clk},
			Sealer:  &hostfake.Sealer{},
			TempDir: t.TempDir(),
			spokes:  spokeRegistry{work: map[string]spokeWork{}},
		}
		var wg sync.WaitGroup
		entered := make(chan struct{}, concWorkers)
		release := make(chan struct{})

		for w := range concWorkers {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				runID := fmt.Sprintf("r-%d-%d", round, worker)
				rctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if !mod.trackInflightStart(runID, cancel) {
					return
				}
				entered <- struct{}{}
				select {
				case <-release:
				case <-rctx.Done():
				}
				mod.trackInflightEnd(runID)
			}(w)
		}

		<-entered
		stopDone := make(chan struct{})
		go func() {
			mod.Stop()
			close(stopDone)
		}()
		close(release)
		<-stopDone
		wg.Wait()
	}
}

// TestConcurrencyGCInterleavedWithActiveRuns runs runGC concurrently with
// active inflight run tracking and recovery key cache writes/evictions.
func TestConcurrencyGCInterleavedWithActiveRuns(t *testing.T) {
	t.Parallel()
	leak.Check(t)
	ctx := context.Background()
	clk := hostfake.NewClock(time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC))
	repo := backupkit.NewSQLiteStore(t)
	bs := newMemBlobStore()

	tg := relayTarget("tg-gc-conc")
	tg.TargetKeySealed = sealTargetKey(tg.ID, bytes.Repeat([]byte{0x77}, 32))
	repo.MustInsertTarget(t, tg)

	mod := &Module{
		Store:   repo,
		Clock:   clk,
		IDs:     ids.Random{Clock: clk},
		Sealer:  &hostfake.Sealer{},
		Blobs:   fakeBlobFactory{store: bs},
		Codec:   fakeCodec{},
		TempDir: t.TempDir(),
		spokes:  spokeRegistry{work: map[string]spokeWork{}},
	}
	defer mod.Stop()

	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range concRounds {
				mod.runGC(ctx)
			}
		}()
	}
	for w := range concWorkers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for r := range concRounds {
				id := fmt.Sprintf("gc-run-%d-%d", idx, r)
				_, cancel := context.WithCancel(ctx)
				if mod.trackInflightStart(id, cancel) {
					mod.trackInflightEnd(id)
				}
				cancel()
				_, _ = mod.recovery().init(module.TypedCall[api.BackupRecoveryKeyInitParams]{Call: &module.Call{Ctx: ctx, Caller: module.Caller{User: "admin"}}, Params: &api.BackupRecoveryKeyInitParams{Format: "bech32"}})
			}
		}(w)
	}
	wg.Wait()
}
