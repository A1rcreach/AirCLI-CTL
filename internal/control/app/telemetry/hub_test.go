package telemetry

import (
	"context"
	"encoding/json"
	"testing"
)

func TestTelemetryHubRingAndSubscribe(t *testing.T) {
	h := NewHub(3)
	ch, unsub := h.Subscribe()
	defer unsub()

	for i := 1; i <= 5; i++ {
		raw, _ := json.Marshal(Sample{TimestampUnix: int64(i * 2), CPUPercent: float64(i * 10)})
		h.Ingest(context.Background(), "n1", raw)
	}
	latest, ok := h.Latest("n1")
	if !ok || latest.CPUPercent != 50 {
		t.Fatalf("latest=%+v ok=%v", latest, ok)
	}
	series := h.Series("n1")
	if len(series) != 3 || series[0].CPUPercent != 30 || series[2].CPUPercent != 50 {
		t.Fatalf("series=%+v", series)
	}
	all := h.AllLatest()
	if len(all) != 1 || all["n1"].CPUPercent != 50 {
		t.Fatalf("all=%+v", all)
	}
	select {
	case s := <-ch:
		if s.NodeID != "n1" {
			t.Fatalf("sub=%+v", s)
		}
	default:
		t.Fatal("expected live subscriber sample")
	}
}
