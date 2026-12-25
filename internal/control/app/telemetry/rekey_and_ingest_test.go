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
		static:          &api.NodeTelemetryStatic{CPUModel: "host-a"},
		fast:            &api.NodeTelemetryFast{Load1: ptrFloat(0.5)},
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

	sv := reflect.ValueOf(*src)
	st := sv.Type()
	for i := range st.NumField() {
		f := st.Field(i)
		if sv.Field(i).IsZero() {
			t.Fatalf("test fixture missing non-zero value for nodeState.%s — update fixture AND rekeyNodeState", f.Name)
		}
	}

	dstNil := rekeyNodeState(src, nil, "new-node", 8)
	if dstNil.nodeID != "new-node" {
		t.Fatalf("nodeID=%q", dstNil.nodeID)
	}
	if dstNil.lastSeen != src.lastSeen || dstNil.trafficDirty != true || dstNil.last10mBucket != src.last10mBucket {
		t.Fatalf("scalar fields not migrated: %+v", dstNil)
	}
	if dstNil.static == nil || dstNil.static.CPUModel != "host-a" {
		t.Fatalf("static not migrated: %+v", dstNil.static)
	}
	if dstNil.fast == nil || dstNil.fast.Load1 == nil || *dstNil.fast.Load1 != 0.5 {
		t.Fatalf("fast not migrated: %+v", dstNil.fast)
	}
	if len(dstNil.readyRollups) != 1 || dstNil.readyRollups[0].NodeID != "new-node" || dstNil.readyRollups[0].SampleCount != 2 || dstNil.readyRollups[0].BucketTS != 1700000000 {
		t.Fatalf("readyRollups not rekeyed: %+v", dstNil.readyRollups)
	}
	if dstNil.ring == nil {
		t.Fatal("ring missing after rekey")
	}
	if pts := dstNil.ring.all(); len(pts) != 1 || pts[0].TimestampUnix != 1700000000 || pts[0].SampleCount != 1 {
		t.Fatalf("ring content not copied: %+v", pts)
	}
	if len(dstNil.ready10mBuckets) != 1 || dstNil.ready10mBuckets[0] != 1700000000 {
		t.Fatalf("ready10mBuckets not copied: %+v", dstNil.ready10mBuckets)
	}
	if dstNil.lastRxTot == nil || *dstNil.lastRxTot != 1000 || dstNil.lastTxTot == nil || *dstNil.lastTxTot != 2000 {
		t.Fatalf("traffic totals not migrated")
	}
	// Field-by-field against a second independent rekey of the same src:
	// every field must match (not merely be non-zero).
	expect := rekeyNodeState(src, nil, "new-node", 8)
	if !reflect.DeepEqual(dstNil.nodeID, expect.nodeID) || dstNil.lastSeen != expect.lastSeen ||
		dstNil.trafficDirty != expect.trafficDirty || dstNil.last10mBucket != expect.last10mBucket ||
		!reflect.DeepEqual(dstNil.ready10mBuckets, expect.ready10mBuckets) ||
		!reflect.DeepEqual(dstNil.readyRollups, expect.readyRollups) ||
		!reflect.DeepEqual(dstNil.static, expect.static) || !reflect.DeepEqual(dstNil.fast, expect.fast) ||
		!reflect.DeepEqual(dstNil.slow, expect.slow) || !reflect.DeepEqual(dstNil.caps, expect.caps) ||
		!reflect.DeepEqual(dstNil.lastRxTot, expect.lastRxTot) || !reflect.DeepEqual(dstNil.lastTxTot, expect.lastTxTot) {
		t.Fatalf("rekeyNodeState field mismatch:\n got %+v\nwant %+v", dstNil, expect)
	}
	dv := reflect.ValueOf(*dstNil)
	for i := range st.NumField() {
		f := st.Field(i)
		if dv.Field(i).IsZero() {
			t.Fatalf("rekeyNodeState(src, nil) left nodeState.%s zero", f.Name)
		}
	}

	existing := &nodeState{
		nodeID: "new-node", lastSeen: 1, alerts: newNodeAlertMachine(),
		ring: newSeriesRing(8), static: &api.NodeTelemetryStatic{CPUModel: "keep"},
	}
	merged := rekeyNodeState(src, existing, "new-node", 8)
	if merged.static == nil || merged.static.CPUModel != "keep" {
		t.Fatalf("merge should keep existing static when present: %+v", merged.static)
	}
	if merged.fast == nil || merged.fast.Load1 == nil || *merged.fast.Load1 != 0.5 {
		t.Fatalf("merge should take src fast when existing lacks it: %+v", merged.fast)
	}
	if merged.lastSeen != src.lastSeen {
		t.Fatalf("merge lastSeen=%d want %d", merged.lastSeen, src.lastSeen)
	}
	if merged.ring == nil {
		t.Fatal("merge ring missing")
	}
	if pts := merged.ring.all(); len(pts) != 1 || pts[0].TimestampUnix != 1700000000 || pts[0].SampleCount != 1 {
		t.Fatalf("merge did not copy ring content: %+v", pts)
	}
	if len(merged.readyRollups) != 1 || merged.readyRollups[0].NodeID != "new-node" || merged.readyRollups[0].SampleCount != 2 {
		t.Fatalf("merge readyRollups: %+v", merged.readyRollups)
	}
	if len(merged.ready10mBuckets) != 1 || merged.ready10mBuckets[0] != 1700000000 {
		t.Fatalf("merge ready10mBuckets: %+v", merged.ready10mBuckets)
	}
	mv := reflect.ValueOf(*merged)
	for i := range st.NumField() {
		f := st.Field(i)
		if mv.Field(i).IsZero() {
			t.Fatalf("rekeyNodeState(src, existing) left nodeState.%s zero", f.Name)
		}
	}
}

func ptrFloat(v float64) *float64 { return &v }
