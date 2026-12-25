package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func TestHubInvalidFrameDoesNotAdvanceLastSeen(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1700000000, 0))
	h := NewHub(16)
	h.Clock = clk
	h.localNodeID = "local"
	h.localStreamErr = errors.New("stream down")

	var alerts []AlertEvent
	h.Alert = func(_ context.Context, ev AlertEvent) {
		alerts = append(alerts, ev)
	}

	// 1. Unknown kind must not create nodeState, advance lastSeen, or clear localStreamErr.
	h.IngestEnvelope(api.HostMetricsEnvelope{
		NodeID: "local",
		Kind:   "bogus",
		TS:     1700000010,
		Data:   json.RawMessage(`{}`),
	})
	// 2. Corrupt JSON payload for known kind must not advance lastSeen.
	h.IngestEnvelope(api.HostMetricsEnvelope{
		NodeID: "local",
		Kind:   "fast",
		TS:     1700000020,
		Data:   json.RawMessage(`{not-valid-json`),
	})
	// 3. Unknown field in payload (strict decode) must not advance lastSeen.
	h.IngestEnvelope(api.HostMetricsEnvelope{
		NodeID: "local",
		Kind:   "fast",
		TS:     1700000030,
		Data:   json.RawMessage(`{"unexpected_field":123}`),
	})

	h.mu.RLock()
	_, exists := h.nodes["local"]
	streamErr := h.localStreamErr
	h.mu.RUnlock()
	if exists {
		t.Fatal("invalid frames must not create nodeState or advance lastSeen")
	}
	if streamErr == nil {
		t.Fatal("invalid frames must not clear localStreamErr")
	}
	if len(alerts) != 0 {
		t.Fatalf("invalid frames must not trigger alerts: %+v", alerts)
	}

	// 4. Valid frame advances lastSeen and clears localStreamErr.
	h.IngestEnvelope(api.HostMetricsEnvelope{
		NodeID: "local",
		Kind:   "fast",
		TS:     1700000040,
		Data:   json.RawMessage(`{"cpu_percent":12.5}`),
	})
	h.mu.RLock()
	ns := h.nodes["local"]
	streamErr = h.localStreamErr
	h.mu.RUnlock()
	if ns == nil || ns.lastSeen != 1700000040 {
		t.Fatalf("valid frame did not advance lastSeen: %+v", ns)
	}
	if streamErr != nil {
		t.Fatalf("valid frame did not clear localStreamErr: %v", streamErr)
	}
}

// TestRekeyNodeStateFieldCompleteness uses reflection to guarantee that EVERY
// field of nodeState is populated in src and migrated by rekeyNodeState (both
// when dst is nil and when dst already exists). If a future change adds a new
// field to nodeState without migrating it in rekeyNodeState, this test fails.
func TestRekeyNodeStateFieldCompleteness(t *testing.T) {
	rx, tx := uint64(1000), uint64(2000)
	ring := newSeriesRing(8)
	ring.push(api.TelemetrySeriesPoint{TimestampUnix: 1700000000, SampleCount: 1})

	src := &nodeState{
		nodeID:          "old-node",
		ring:            ring,
		static:          &api.NodeTelemetryStatic{},
		fast:            &api.NodeTelemetryFast{},
		slow:            &api.NodeTelemetrySlow{},
		caps:            &api.NodeTelemetryCapabilities{},
		lastSeen:        1700000050,
		alerts:          newNodeAlertMachine(),
		curAcc:          newMinuteAccumulator(1700000040),
		readyRollups:    []port.TelemetryRollupRow{{NodeID: "old-node", BucketTS: 1700000000, SampleCount: 2}},
		ready10mBuckets: []int64{1700000000},
		last10mBucket:   1700000000,
		lastRxTot:       &rx,
		lastTxTot:       &tx,
		trafficDirty:    true,
	}

	// Guard: assert via reflection that EVERY field of src is non-zero so a
	// newly added field on nodeState cannot silently bypass this test.
	sv := reflect.ValueOf(*src)
	st := sv.Type()
	for i := range st.NumField() {
		f := st.Field(i)
		if sv.Field(i).IsZero() {
			t.Fatalf("test fixture missing non-zero value for nodeState.%s — update fixture AND rekeyNodeState", f.Name)
		}
	}

	// Case 1: dst == nil (the !dstOK path that previously forgot rollup.NodeID).
	dstNil := rekeyNodeState(src, nil, "new-node", 8)
	dv := reflect.ValueOf(*dstNil)
	for i := range st.NumField() {
		f := st.Field(i)
		if dv.Field(i).IsZero() {
			t.Fatalf("rekeyNodeState(src, nil) left nodeState.%s zero (unmigrated)", f.Name)
		}
	}
	if dstNil.nodeID != "new-node" {
		t.Fatalf("dstNil.nodeID=%q, want new-node", dstNil.nodeID)
	}
	if len(dstNil.readyRollups) != 1 || dstNil.readyRollups[0].NodeID != "new-node" {
		t.Fatalf("dstNil.readyRollups NodeID not rekeyed: %+v", dstNil.readyRollups)
	}
	if len(dstNil.ring.all()) != 1 {
		t.Fatalf("dstNil.ring points not copied: %+v", dstNil.ring.all())
	}

	// Case 2: dst != nil (merging into an existing destination state).
	existing := &nodeState{
		nodeID:          "new-node",
		ring:            newSeriesRing(8),
		readyRollups:    []port.TelemetryRollupRow{{NodeID: "new-node", BucketTS: 1700000060, SampleCount: 1}},
		ready10mBuckets: []int64{1700000600},
	}
	existing.ring.push(api.TelemetrySeriesPoint{TimestampUnix: 1700000060, SampleCount: 1})
	merged := rekeyNodeState(src, existing, "new-node", 8)
	mv := reflect.ValueOf(*merged)
	for i := range st.NumField() {
		f := st.Field(i)
		if mv.Field(i).IsZero() {
			t.Fatalf("rekeyNodeState(src, existing) left nodeState.%s zero", f.Name)
		}
	}
	if len(merged.readyRollups) != 2 {
		t.Fatalf("expected 2 merged rollups, got %d", len(merged.readyRollups))
	}
	for _, r := range merged.readyRollups {
		if r.NodeID != "new-node" {
			t.Fatalf("merged rollup has stale NodeID %q", r.NodeID)
		}
	}
	if len(merged.ring.all()) != 2 {
		t.Fatalf("expected 2 merged ring points, got %d", len(merged.ring.all()))
	}
}
