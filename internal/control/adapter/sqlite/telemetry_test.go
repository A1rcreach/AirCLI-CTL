package sqlite

import (
	"context"
	"testing"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func TestHubLocalMetadataAndTelemetryRekeySQLite(t *testing.T) {
	ctx := context.Background()
	s, err := Open(":memory:", "k1")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// 1. Round-trip LocalName, LocalLabels, LocalJoinedAt in node_hub.
	want := dn.HubState{
		Mode:          dn.HubOff,
		HeartbeatSec:  30,
		OfflineSec:    90,
		UpdatedAt:     1_700_000_100,
		LocalName:     "aircreach-tokyo-server",
		LocalLabels:   map[string]string{"region": "ap-northeast-1", "country": "JP"},
		LocalJoinedAt: 1_700_000_000,
	}
	if err := s.Write(ctx, func(tx port.Tx) error { return tx.HubPut(want) }); err != nil {
		t.Fatal(err)
	}
	var got dn.HubState
	if err := s.Read(ctx, func(tx port.Tx) error {
		var e error
		got, e = tx.HubGet()
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if got.LocalName != want.LocalName || got.LocalJoinedAt != want.LocalJoinedAt || got.LocalLabels["region"] != "ap-northeast-1" || got.LocalLabels["country"] != "JP" {
		t.Fatalf("HubGet local metadata mismatch: got %+v", got)
	}

	// 2. RekeyTelemetryNode migrates 1m rollups and merges monthly traffic atomically.
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.UpsertTelemetry1m(port.Telemetry1mRow{NodeID: "local", BucketTS: 600, CPUAvg: 20}); err != nil {
			return err
		}
		if err := tx.UpsertTelemetry1m(port.Telemetry1mRow{NodeID: "local", BucketTS: 660, CPUAvg: 30}); err != nil {
			return err
		}
		if err := tx.RecordTrafficSample("local", "2026-05", 1000, 500, 600); err != nil {
			return err
		}
		if err := tx.RecordTrafficSample("local", "2026-05", 4000, 2000, 660); err != nil {
			return err
		}
		// Seed a pre-existing row on destination to verify merge semantics too.
		if err := tx.RecordTrafficSample("hub-1", "2026-05", 100, 50, 500); err != nil {
			return err
		}
		if err := tx.RecordTrafficSample("hub-1", "2026-05", 600, 250, 560); err != nil {
			return err
		}
		return tx.RekeyTelemetryNode("local", "hub-1")
	}); err != nil {
		t.Fatal(err)
	}

	var localRows, hubRows []port.Telemetry1mRow
	var traffic []port.TrafficMonthlyRow
	if err := s.Read(ctx, func(tx port.Tx) error {
		var e error
		if localRows, e = tx.ListTelemetry1m("local", 0); e != nil {
			return e
		}
		if hubRows, e = tx.ListTelemetry1m("hub-1", 0); e != nil {
			return e
		}
		traffic, e = tx.ListTrafficMonthly("2026-05")
		return e
	}); err != nil {
		t.Fatal(err)
	}
	if len(localRows) != 0 {
		t.Fatalf("expected 0 local 1m rows after rekey, got %d", len(localRows))
	}
	if len(hubRows) != 2 || hubRows[0].BucketTS != 600 || hubRows[1].BucketTS != 660 {
		t.Fatalf("expected 2 hub-1 1m rows after rekey, got %+v", hubRows)
	}
	if len(traffic) != 1 || traffic[0].NodeID != "hub-1" || traffic[0].RxBytes != 3500 || traffic[0].TxBytes != 1700 || traffic[0].LastRx != 4000 || traffic[0].LastTx != 2000 {
		t.Fatalf("unexpected merged monthly traffic: %+v", traffic)
	}
}
