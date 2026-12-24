package telemetry

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func FuzzTelemetryFrameParse(f *testing.F) {
	clk := hostfake.NewClock(time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC))
	valid, _ := json.Marshal(makeFastEnv("node-fuzz", clk.Now().Unix(), 55.2, 4<<30, 8<<30, 1024, 2048))
	f.Add(valid)
	f.Add([]byte(`{"node_id":"n1","ts":1766534400,"tier":"fast","payload":{}}`))
	f.Add([]byte(`{"node_id":"n1","ts":-1,"tier":"slow","payload":null}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`not-json`))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		h := NewHub(16)
		h.Clock = clk
		h.Store = newMemStore()
		h.Ingest(context.Background(), "node-fuzz", data)
	})
}
