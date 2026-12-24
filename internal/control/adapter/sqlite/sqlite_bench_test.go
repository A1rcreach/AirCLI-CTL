package sqlite

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

var benchRunSeq atomic.Int64

func openBenchDB(b *testing.B) *DB {
	b.Helper()
	dir := b.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		b.Fatal(err)
	}
	db, err := Open(filepath.Join(dir, "bench.db"), "bench-key")
	if err != nil {
		b.Fatalf("sqlite.Open: %v", err)
	}
	b.Cleanup(func() { _ = db.Close() })
	return db
}

func BenchmarkSQLiteBackupOps(b *testing.B) {
	ctx := context.Background()
	db := openBenchDB(b)

	tg := dbackup.Target{
		ID:                "tg-bench",
		Name:              "bench",
		Kind:              dbackup.TargetFilesystem,
		ConfigJSON:        `{"path":"/tmp/b","prefix":"p"}`,
		TransferMode:      dbackup.TransferHubRelay,
		NetworkScope:      dbackup.NetworkPrivateAllowed,
		ConditionalCreate: dbackup.ConditionalRequired,
		RetentionLockJSON: `{"mode":"none"}`,
		ProbeState:        dbackup.ProbeUnprobed,
		Enabled:           true,
	}
	pol := dbackup.Policy{
		ID:                    "pol-bench",
		Name:                  "bench-pol",
		SourceKind:            dbackup.SourceHubControl,
		SourceSpecJSON:        "{}",
		TargetID:              tg.ID,
		ScheduleExpr:          "@daily",
		Timezone:              "UTC",
		MisfirePolicy:         dbackup.MisfireSkip,
		RetentionJSON:         `{"keep_last":100,"min_keep":1}`,
		FailureAlertThreshold: 1,
		Enabled:               true,
	}
	if err := db.Write(ctx, func(r port.Tx) error {
		if err := r.InsertBackupTarget(tg); err != nil {
			return err
		}
		return r.InsertBackupPolicy(pol)
	}); err != nil {
		b.Fatal(err)
	}

	b.Run("BatchTx50Runs", func(b *testing.B) {
		b.ReportAllocs()
		polID := pol.ID
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := db.Write(ctx, func(r port.Tx) error {
				for range 50 {
					idSeq := benchRunSeq.Add(1)
					now := int64(1766534400) + idSeq
					if err := r.InsertBackupRun(dbackup.Run{
						ID:          fmt.Sprintf("run-%d", idSeq),
						PolicyID:    &polID,
						PolicyName:  pol.Name,
						TriggerKind: dbackup.TriggerManual,
						State:       dbackup.RunSucceeded,
						StartedAt:   &now,
						FinishedAt:  &now,
						CreatedAt:   now,
					}); err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("KeysetPaginationRuns", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := db.Read(ctx, func(r port.Tx) error {
				_, err := r.ListBackupRuns(pol.ID, 50)
				return err
			}); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("ExpiryScanGrants", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := db.Write(ctx, func(r port.Tx) error {
				_, err := r.DeleteExpiredGrants(1766534400)
				return err
			}); err != nil {
				b.Fatal(err)
			}
		}
	})
}
