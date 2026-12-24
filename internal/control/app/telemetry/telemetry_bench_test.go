package telemetry

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func BenchmarkTelemetryIngestAndAggregate(b *testing.B) {
	clk := hostfake.NewClock(time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC))
	h := NewHub(120)
	h.Clock = clk
	h.Store = newMemStore()

	env := makeFastEnv("node-bench-1", clk.Now().Unix(), 42.5, 8<<30, 16<<30, 1<<20, 2<<20)
	raw, err := json.Marshal(env)
	if err != nil {
		b.Fatal(err)
	}

	b.Run("IngestRawJSON", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(raw)))
		ctx := context.Background()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			nodeID := fmt.Sprintf("node-%d", i%16)
			h.Ingest(ctx, nodeID, raw)
		}
	})

	b.Run("AllLatest16Nodes", func(b *testing.B) {
		ctx := context.Background()
		for i := range 16 {
			h.Ingest(ctx, fmt.Sprintf("node-%d", i), raw)
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = h.AllLatest()
		}
	})
}
