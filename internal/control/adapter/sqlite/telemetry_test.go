package sqlite

import (
	"context"
	"math"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func f64p(v float64) *float64 { return &v }
func u64p(v uint64) *uint64   { return &v }

func TestTelemetryDualRollupNullVsZeroWeightedAndPrune(t *testing.T) {
	t.Parallel()
	db, err := Open(":memory:", "mk-1")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()

	// Bucket 1: cpu_avg=20, count=30, psi_cpu=NULL, load1_avg=0 (explicit zero vs NULL!)
	// Bucket 2: cpu_avg=60, count=10, cpu_max=90
	if err := db.Write(ctx, func(tx port.Tx) error {
		if err := tx.UpsertRollup1m(port.TelemetryRollupRow{
			NodeID: "n1", BucketTS: 600, SampleCount: 30,
			CPUAvg: f64p(20), CPUMax: f64p(40),
			Load1Avg: f64p(0), Load1Max: f64p(0),
			MemUsedAvg: u64p(1000), MemTotal: u64p(4000),
		}); err != nil {
			return err
		}
		return tx.UpsertRollup1m(port.TelemetryRollupRow{
			NodeID: "n1", BucketTS: 660, SampleCount: 10,
			CPUAvg: f64p(60), CPUMax: f64p(90),
			MemUsedAvg: u64p(2000), MemTotal: u64p(4000),
		})
	}); err != nil {
		t.Fatal(err)
	}

	// Verify NULL vs 0 round-trip on 1m table
	var rows1m []port.TelemetryRollupRow
	if err := db.Read(ctx, func(tx port.Tx) error {
		var e error
		rows1m, e = tx.ListRollup1m("n1", 0, 0)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if len(rows1m) != 2 {
		t.Fatalf("expected 2 1m rows, got %d", len(rows1m))
	}
	if rows1m[0].PSICPUAvg != nil {
		t.Fatalf("expected nil PSICPUAvg, got %v", *rows1m[0].PSICPUAvg)
	}
	if rows1m[0].Load1Avg == nil || *rows1m[0].Load1Avg != 0 {
		t.Fatalf("expected explicit 0 Load1Avg, got %v", rows1m[0].Load1Avg)
	}
	if rows1m[1].Load1Avg != nil {
		t.Fatalf("expected nil Load1Avg on row 2, got %v", *rows1m[1].Load1Avg)
	}

	// Verify exact weighted 1m -> 10m aggregation: (20*30 + 60*10) / 40 = 30.0, max = 90.0
	if err := db.Write(ctx, func(tx port.Tx) error {
		agg, ok, err := tx.Aggregate1mTo10m("n1", 600)
		if err != nil {
			return err
		}
		if !ok {
			t.Fatal("expected non-empty 10m aggregate")
		}
		if agg.SampleCount != 40 {
			t.Fatalf("expected sample_count=40, got %d", agg.SampleCount)
		}
		if agg.CPUAvg == nil || math.Abs(*agg.CPUAvg-30.0) > 1e-6 {
			t.Fatalf("expected weighted cpu_avg=30.0, got %v", agg.CPUAvg)
		}
		if agg.CPUMax == nil || *agg.CPUMax != 90.0 {
			t.Fatalf("expected cpu_max=90.0, got %v", agg.CPUMax)
		}
		if agg.PSICPUAvg != nil {
			t.Fatalf("expected nil psi_cpu_avg in 10m rollup, got %v", *agg.PSICPUAvg)
		}
		return tx.UpsertRollup10m(agg)
	}); err != nil {
		t.Fatal(err)
	}

	// Verify prune with limit
	var pruned int64
	if err := db.Write(ctx, func(tx port.Tx) error {
		var e error
		pruned, e = tx.PruneRollup1m(650, 10)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if pruned != 1 {
		t.Fatalf("expected 1 pruned row, got %d", pruned)
	}
}

func TestTrafficMonthlyRebootWrapAndRekey(t *testing.T) {
	t.Parallel()
	db, err := Open(":memory:", "mk-1")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()

	if err := db.Write(ctx, func(tx port.Tx) error {
		if err := tx.RecordTrafficSample("local", "2026-12", 1000, 2000, 10); err != nil {
			return err
		}
		if err := tx.RecordTrafficSample("local", "2026-12", 1500, 2500, 20); err != nil {
			return err
		}
		// Simulate host reboot: counters reset to 300 / 400 (< last 1500 / 2500)
		if err := tx.RecordTrafficSample("local", "2026-12", 300, 400, 30); err != nil {
			return err
		}
		return tx.RekeyTelemetryNode("local", "hub-1")
	}); err != nil {
		t.Fatal(err)
	}

	var rows []port.TrafficMonthlyRow
	if err := db.Read(ctx, func(tx port.Tx) error {
		var e error
		rows, e = tx.ListTrafficMonthly("2026-12")
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].NodeID != "hub-1" {
		t.Fatalf("expected rekeyed hub-1 row, got %+v", rows)
	}
	// Delta 1: 500/500 + Reboot delta: 300/400 = 800/900
	if rows[0].RxBytes != 800 || rows[0].TxBytes != 900 {
		t.Fatalf("expected rx=800 tx=900, got rx=%d tx=%d", rows[0].RxBytes, rows[0].TxBytes)
	}
}
