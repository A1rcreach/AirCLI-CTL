package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/matcher"
)

func TestNotifyForwardCorruptJSONErrors(t *testing.T) {
	t.Parallel()
	s := fresh(t)
	ctx := context.Background()

	// Seed valid meta then corrupt overflow_by_topic_json directly.
	if err := s.Write(ctx, func(tx port.Tx) error {
		return tx.ForwardMetaPut(notify.ForwardMeta{
			SpokeEpoch:      "epoch-1",
			OverflowByTopic: map[string]int64{"disk": 2},
			OverflowTopFP:   map[string]int64{"fp1": 2},
		})
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE notify_forward_meta SET overflow_by_topic_json='{corrupt' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := s.Read(ctx, func(tx port.Tx) error {
		_, _, err := tx.ForwardMetaGet()
		return err
	}); err == nil {
		t.Fatal("expected error decoding corrupt overflow_by_topic_json, got nil")
	}

	// Corrupt nodes.labels must return error from NodeAuthInfo, not empty map.
	if _, err := s.db.Exec(`INSERT INTO nodes(id,name,labels,status,joined_at) VALUES('n-bad','n-bad','{bad','online',1)`); err != nil {
		t.Fatal(err)
	}
	if err := s.Read(ctx, func(tx port.Tx) error {
		_, _, _, err := tx.NodeAuthInfo("n-bad")
		return err
	}); err == nil {
		t.Fatal("expected error decoding corrupt nodes.labels, got nil")
	}
}

func TestNotifyPolicyCorruptJSONErrors(t *testing.T) {
	t.Parallel()
	s := fresh(t)
	ctx := context.Background()

	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.CreateRoute(notify.Route{
			ID: "r1", Name: "r1", Priority: 1, Enabled: true,
			Matchers:   []matcher.Spec{{Name: "severity", Op: matcher.OpEqual, Value: "critical"}},
			ChannelIDs: []string{"ch1"},
			CreatedAt:  1, UpdatedAt: 1,
		}); err != nil {
			return err
		}
		return tx.CreateSilence(notify.Silence{
			ID: "s1", Matchers: []matcher.Spec{{Name: "topic", Op: matcher.OpEqual, Value: "disk"}},
			StartsAt: 1, EndsAt: 100, CreatedAt: 1, UpdatedAt: 1,
		})
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := s.db.Exec(`UPDATE notify_routes SET matchers_json='[corrupt' WHERE id='r1'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Read(ctx, func(tx port.Tx) error {
		_, _, err := tx.GetRoute("r1")
		return err
	}); err == nil {
		t.Fatal("expected error decoding corrupt notify_routes.matchers_json, got nil")
	}

	if _, err := s.db.Exec(`UPDATE notify_silences SET matchers_json='not-json' WHERE id='s1'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Read(ctx, func(tx port.Tx) error {
		_, _, err := tx.GetSilence("s1")
		return err
	}); err == nil {
		t.Fatal("expected error decoding corrupt notify_silences.matchers_json, got nil")
	}
}

func TestTelemetryUint64OverflowAndCorruptRejection(t *testing.T) {
	t.Parallel()
	s := fresh(t)
	ctx := context.Background()

	overflowVal := uint64(math.MaxInt64) + 1
	// 1. PutRollup1m rejects uint64 > math.MaxInt64.
	if err := s.Write(ctx, func(tx port.Tx) error {
		return tx.UpsertRollup1m(port.TelemetryRollupRow{
			NodeID:      "n1",
			BucketTS:    60,
			SampleCount: 1,
			MemTotal:    &overflowVal,
		})
	}); !errors.Is(err, ErrUint64Overflow) {
		t.Fatalf("PutRollup1m overflow err=%v, want %v", err, ErrUint64Overflow)
	}

	// 2. MaxInt64 round-trips losslessly.
	maxOK := uint64(math.MaxInt64)
	if err := s.Write(ctx, func(tx port.Tx) error {
		return tx.UpsertRollup1m(port.TelemetryRollupRow{
			NodeID:      "n1",
			BucketTS:    120,
			SampleCount: 1,
			MemTotal:    &maxOK,
		})
	}); err != nil {
		t.Fatalf("PutRollup1m maxOK: %v", err)
	}
	var rows []port.TelemetryRollupRow
	if err := s.Read(ctx, func(tx port.Tx) error {
		var err error
		rows, err = tx.ListRollup1m("n1", 0, 200)
		return err
	}); err != nil {
		t.Fatalf("ListRollup1m: %v", err)
	}
	if len(rows) != 1 || rows[0].MemTotal == nil || *rows[0].MemTotal != maxOK {
		t.Fatalf("lossless round-trip failed: %+v", rows)
	}

	// 3. Corrupt negative value in DB is explicitly rejected.
	if _, err := s.db.Exec(`UPDATE telemetry_rollup_1m SET mem_total=-5 WHERE node_id='n1' AND bucket_ts=120`); err != nil {
		t.Fatal(err)
	}
	if err := s.Read(ctx, func(tx port.Tx) error {
		_, err := tx.ListRollup1m("n1", 0, 200)
		return err
	}); !errors.Is(err, ErrUint64Corrupt) {
		t.Fatalf("ListRollup1m negative err=%v, want %v", err, ErrUint64Corrupt)
	}

	// 4. RecordTrafficSample rejects overflow on initial sample and on sum.
	if err := s.Write(ctx, func(tx port.Tx) error {
		return tx.RecordTrafficSample("n2", "2026-12", overflowVal, 0, 100)
	}); !errors.Is(err, ErrUint64Overflow) {
		t.Fatalf("RecordTrafficSample overflow err=%v, want %v", err, ErrUint64Overflow)
	}
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.RecordTrafficSample("n2", "2026-12", 10, 0, 100); err != nil {
			return err
		}
		// Reset counter (curr < last) with huge value still fits once, then second exceeds MaxInt64.
		if err := tx.RecordTrafficSample("n2", "2026-12", uint64(math.MaxInt64)-5, 0, 101); err != nil {
			return err
		}
		return tx.RecordTrafficSample("n2", "2026-12", 100, 0, 102)
	}); !errors.Is(err, ErrUint64Overflow) {
		t.Fatalf("RecordTrafficSample sum overflow err=%v, want %v", err, ErrUint64Overflow)
	}
}

func TestMonitorScanBatchMetadataIntegrity(t *testing.T) {
	t.Parallel()
	s := fresh(t)
	ctx := context.Background()

	// Gap in chunk indices (idx=0 and idx=2 for Chunks=2): COUNT(*)=2, but NOT ready!
	var ready bool
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.PutScanChunk(port.ScanChunk{ScanID: "scan-gap", Index: 0, Total: 2, Findings: []byte(`[{"k":"a"}]`)}); err != nil {
			return err
		}
		if err := tx.PutScanChunk(port.ScanChunk{ScanID: "scan-gap", Index: 2, Total: 2, Findings: []byte(`[{"k":"b"}]`)}); err != nil {
			return err
		}
		var err error
		ready, err = tx.PutScanSummary(port.ScanSummary{ScanID: "scan-gap", Mode: "full", Complete: true, StartedAt: 100, FindingCount: 2, Chunks: 2})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if ready {
		t.Fatal("scan with gapped chunk indices (0, 2) must not be marked ready")
	}

	// Mismatched chunk.Total (total=3 when summary declares Chunks=2): NOT ready!
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.PutScanChunk(port.ScanChunk{ScanID: "scan-tot", Index: 0, Total: 3, Findings: []byte(`[{"k":"a"}]`)}); err != nil {
			return err
		}
		if err := tx.PutScanChunk(port.ScanChunk{ScanID: "scan-tot", Index: 1, Total: 2, Findings: []byte(`[{"k":"b"}]`)}); err != nil {
			return err
		}
		var err error
		ready, err = tx.PutScanSummary(port.ScanSummary{ScanID: "scan-tot", Mode: "full", Complete: true, StartedAt: 100, FindingCount: 2, Chunks: 2})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if ready {
		t.Fatal("scan with mismatched chunk total must not be marked ready")
	}

	// FindingCount mismatch: TakeScanReport must fail with error and NOT delete rows.
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.PutScanChunk(port.ScanChunk{ScanID: "scan-cnt", Index: 0, Total: 2, Findings: []byte(`[{"k":"a"}]`)}); err != nil {
			return err
		}
		if err := tx.PutScanChunk(port.ScanChunk{ScanID: "scan-cnt", Index: 1, Total: 2, Findings: []byte(`[{"k":"b"}]`)}); err != nil {
			return err
		}
		var err error
		ready, err = tx.PutScanSummary(port.ScanSummary{ScanID: "scan-cnt", Mode: "full", Complete: true, StartedAt: 100, FindingCount: 5, Chunks: 2})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !ready {
		t.Fatal("chunks 0..1 present, expected ready=true before TakeScanReport count verification")
	}
	if err := s.Write(ctx, func(tx port.Tx) error {
		_, _, _, err := tx.TakeScanReport("scan-cnt")
		return err
	}); err == nil {
		t.Fatal("expected TakeScanReport to fail on finding_count mismatch")
	}

	// Complete valid scan succeeds.
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.PutScanChunk(port.ScanChunk{ScanID: "scan-ok", Index: 0, Total: 2, Findings: []byte(`[{"k":"a"}]`)}); err != nil {
			return err
		}
		if err := tx.PutScanChunk(port.ScanChunk{ScanID: "scan-ok", Index: 1, Total: 2, Findings: []byte(`[{"k":"b"}]`)}); err != nil {
			return err
		}
		var err error
		ready, err = tx.PutScanSummary(port.ScanSummary{ScanID: "scan-ok", Mode: "full", Complete: true, StartedAt: 100, FindingCount: 2, Chunks: 2})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !ready {
		t.Fatal("expected valid scan to be ready")
	}
	var gotOK bool
	if err := s.Write(ctx, func(tx port.Tx) error {
		var err error
		_, _, gotOK, err = tx.TakeScanReport("scan-ok")
		return err
	}); err != nil || !gotOK {
		t.Fatalf("TakeScanReport valid scan: ok=%v err=%v", gotOK, err)
	}
}

func TestDecodeUint64FromFloatRejectsTwoToSixtyThree(t *testing.T) {
	t.Parallel()
	// float64(MaxInt64) rounds to 2^63; the old ">" check accepted it.
	n := sql.Null[float64]{V: float64(math.MaxInt64), Valid: true}
	if _, err := DecodeUint64FromFloat(n); err == nil {
		t.Fatal("expected overflow for float64(MaxInt64) (== 2^63)")
	}
	n.V = 9223372036854775808.0 // exact 2^63
	if _, err := DecodeUint64FromFloat(n); err == nil {
		t.Fatal("expected overflow for 2^63")
	}
}

func TestJSONColScanNilClearsValue(t *testing.T) {
	t.Parallel()
	col := JSONCol[map[string]string]{Val: map[string]string{"k": "v"}, Empty: "{}"}
	if err := col.Scan(nil); err != nil {
		t.Fatal(err)
	}
	if len(col.Val) != 0 {
		t.Fatalf("Scan(nil) must clear value, got %#v", col.Val)
	}
}
