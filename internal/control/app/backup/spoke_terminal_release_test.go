package backup

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

// I-05: a terminal restore report releases the hard-timeout monitor by
// cancelling the restore work context.
func TestSpokeRestoreReportCancelsWorkContext(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"succeeded", "failed"} {
		t.Run(phase, func(t *testing.T) {
			mod, repo, _, _ := newSpokeMod(t)
			clk := mod.Clock.(*hostfake.Clock)
			_, _, _, _ = spokeLocalFixture(t, repo, clk)
			repo.MustInsertSnapshot(t, dbackup.Snapshot{ID: "s-restore", PolicyID: "pol-local", TargetID: "tg-local"})

			restoreID, doneCh, err := mod.StartSpokeRestore(context.Background(), "s-restore", "", nil, nil, nil)
			if err != nil {
				t.Fatalf("StartSpokeRestore: %v", err)
			}
			w, ok := mod.spokes.getWork(restoreID)
			if !ok {
				t.Fatal("restore work not registered")
			}
			entry := w.(*workEntry[restoreWork])
			if entry.ctx.Err() != nil {
				t.Fatal("restore context cancelled before completion")
			}
			if err := mod.HandleBackupReport(context.Background(), "spoke-1", port.BackupNodeReport{
				RunID: restoreID, Phase: phase, ErrorCode: "restore_failed", ErrorDetail: "boom",
			}); err != nil {
				t.Fatalf("HandleBackupReport: %v", err)
			}
			<-doneCh
			if entry.ctx.Err() == nil {
				t.Fatal("terminal restore report did not cancel entry.ctx; timeout monitor goroutine leaks until hard timeout")
			}
		})
	}
}

// I-05: when the consumer fails first, the producer's io.ErrClosedPipe echo is
// not reported as the root cause.
func TestPipeTransferAttributesConsumerFailure(t *testing.T) {
	t.Parallel()
	uploadErr := errors.New("upload rejected")
	out := pipeTransfer(context.Background(),
		func(_ context.Context, pw *io.PipeWriter) error {
			_, err := pw.Write(make([]byte, 1<<20))
			return err
		},
		func(_ context.Context, _ *io.PipeReader) error { return uploadErr },
	)
	if out.Side != pipeConsumerFailed || !errors.Is(out.Err, uploadErr) {
		t.Fatalf("consumer failure attributed as side=%d err=%v, want consumer/%v", out.Side, out.Err, uploadErr)
	}

	encodeErr := errors.New("encode broke")
	out = pipeTransfer(context.Background(),
		func(_ context.Context, pw *io.PipeWriter) error { return encodeErr },
		func(_ context.Context, pr *io.PipeReader) error { _, err := io.Copy(io.Discard, pr); return err },
	)
	if out.Side != pipeProducerFailed || !errors.Is(out.Err, encodeErr) {
		t.Fatalf("producer failure attributed as side=%d err=%v, want producer/%v", out.Side, out.Err, encodeErr)
	}

	out = pipeTransfer(context.Background(),
		func(_ context.Context, pw *io.PipeWriter) error { _, err := pw.Write([]byte("ok")); return err },
		func(_ context.Context, pr *io.PipeReader) error { _, err := io.Copy(io.Discard, pr); return err },
	)
	if out.Side != pipeOK || out.Err != nil {
		t.Fatalf("success attributed as side=%d err=%v", out.Side, out.Err)
	}
}

// Consumer failure must cancel the producer sub-context so produce observes
// context.Canceled instead of spinning on a broken pipe forever.
func TestPipeTransferCancelsProducerOnConsumerFailure(t *testing.T) {
	t.Parallel()
	var sawCancel atomic.Bool
	uploadErr := errors.New("upload rejected")
	out := pipeTransfer(context.Background(),
		func(ctx context.Context, pw *io.PipeWriter) error {
			buf := make([]byte, 1<<16)
			for {
				if ctx.Err() != nil {
					sawCancel.Store(true)
					return ctx.Err()
				}
				if _, err := pw.Write(buf); err != nil {
					return err
				}
			}
		},
		func(_ context.Context, _ *io.PipeReader) error { return uploadErr },
	)
	if out.Side != pipeConsumerFailed || !errors.Is(out.Err, uploadErr) {
		t.Fatalf("side=%d err=%v, want consumer/%v", out.Side, out.Err, uploadErr)
	}
	if !sawCancel.Load() {
		t.Fatal("producer did not observe context cancellation after consumer failure")
	}
}

// StartSpokeRestore must register inflight tracking so Module.Stop waits and
// converges the spokes registry + doneCh (no orphan monitor / hung waiter).
func TestStartSpokeRestoreStopConvergesInflight(t *testing.T) {
	t.Parallel()
	mod, repo, _, _ := newSpokeMod(t)
	clk := mod.Clock.(*hostfake.Clock)
	_, _, _, _ = spokeLocalFixture(t, repo, clk)
	repo.MustInsertSnapshot(t, dbackup.Snapshot{ID: "s-restore", PolicyID: "pol-local", TargetID: "tg-local", CiphertextBytes: 1})

	// Start so Stop has a real baseCancel; restore still registers via trackInflightStart.
	if err := mod.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	restoreID, doneCh, err := mod.StartSpokeRestore(context.Background(), "s-restore", "", nil, nil, nil)
	if err != nil {
		t.Fatalf("StartSpokeRestore: %v", err)
	}
	if mod.inflightCount() < 1 {
		t.Fatal("restore must be tracked as inflight")
	}
	if _, ok := mod.spokes.getWork(restoreID); !ok {
		t.Fatal("restore work not registered")
	}

	stopped := make(chan struct{})
	go func() {
		mod.Stop()
		close(stopped)
	}()

	select {
	case err := <-doneCh:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("doneCh err=%v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not finish restore doneCh")
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return; restore inflight likely leaked")
	}
	if _, ok := mod.spokes.getWork(restoreID); ok {
		t.Fatal("restore work still in spokes after Stop")
	}
	if mod.inflightCount() != 0 {
		t.Fatalf("inflight=%d after Stop", mod.inflightCount())
	}
}
