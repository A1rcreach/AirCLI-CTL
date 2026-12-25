package telemetry

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
)

func TestAlertConcurrentMultiDimNoMaskingAndForDebounceAndRecovery(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1700010000, 0))
	h := NewHub(10)
	h.Clock = clk

	type fired struct {
		topic, severity, metric, target string
	}
	var events []fired
	h.Alert = func(_ context.Context, ev AlertEvent) {
		topic, severity, args := ev.Topic, ev.Severity, ev.Args
		m, _ := args["metric"].(string)
		tgt, _ := args["target"].(string)
		events = append(events, fired{topic: topic, severity: severity, metric: m, target: tgt})
	}

	ctx := context.Background()
	pushBreach := func(ts int64, cpu float64, diskUsed uint64, inodePct float64, failedUnits int, smartHealthy bool) {
		h.IngestEnvelope(makeFastEnv("n1", ts, cpu, 100, 400, 0, 0))
		slowRaw, _ := json.Marshal(api.NodeTelemetrySlow{
			Mounts: []api.NodeTelemetryMount{
				{Mount: "/", FS: "ext4", UsedBytes: 10, TotalBytes: 100, InodeUsedPct: f64p(inodePct)},
				{Mount: "/data", FS: "xfs", UsedBytes: diskUsed, TotalBytes: 100},
			},
		})
		h.IngestEnvelope(api.HostMetricsEnvelope{NodeID: "n1", Kind: "slow", TS: ts, Data: slowRaw})
		capRaw, _ := json.Marshal(api.NodeTelemetryCapabilities{
			Systemd: &api.NodeTelemetrySystemdCap{
				NodeTelemetryCapabilityState: api.NodeTelemetryCapabilityState{Status: "ready", ObservedAt: ts},
				FailedCount:                  failedUnits,
			},
			SMART: &api.NodeTelemetrySMARTCap{
				NodeTelemetryCapabilityState: api.NodeTelemetryCapabilityState{Status: "degraded", ObservedAt: ts},
				Disks:                        []api.NodeTelemetrySMARTDisk{{Device: "nvme0", Healthy: &smartHealthy}},
			},
		})
		h.IngestEnvelope(api.HostMetricsEnvelope{NodeID: "n1", Kind: "cap", TS: ts, Data: capRaw})
	}

	// 1. T=0: transient spike (CPU=98, /data=97%, inode=96%, failed=1, SMART=unhealthy)
	// SMART has ForSec=0 (immediate critical), while CPU/disk/inode/systemd require ForSec=60s!
	pushBreach(1700010000, 98, 97, 96, 1, false)
	h.Step(ctx)
	if len(events) != 1 || events[0].metric != "smart" || events[0].severity != "critical" {
		t.Fatalf("expected only immediate SMART critical alert at T=0, got %+v", events)
	}

	// 2. T=30: still below ForSec=60s -> no threshold alerts yet
	clk.Set(time.Unix(1700010030, 0))
	pushBreach(1700010030, 98, 97, 96, 1, false)
	h.Step(ctx)
	if len(events) != 1 {
		t.Fatalf("expected no debounced alerts before 60s, got %+v", events)
	}

	// 3. T=60: sustained 60s -> ALL four dimensions (cpu, disk:/data, inode:/, systemd) fire concurrently without else-if masking!
	clk.Set(time.Unix(1700010060, 0))
	pushBreach(1700010060, 98, 97, 96, 1, false)
	h.Step(ctx)
	gotMetrics := map[string]bool{}
	for _, ev := range events[1:] {
		if ev.topic == "node.threshold" {
			gotMetrics[ev.metric+":"+ev.target] = true
		}
	}
	for _, want := range []string{"cpu:", "disk:/data", "inode:/", "systemd_failed:"} {
		if !gotMetrics[want] {
			t.Fatalf("expected concurrent alert %q to fire without masking, got %+v", want, gotMetrics)
		}
	}

	// 4. Hysteresis band check: CPU drops to 90% (> 85% recover threshold) -> MUST NOT resolve
	events = nil
	clk.Set(time.Unix(1700010100, 0))
	pushBreach(1700010100, 90, 50, 10, 0, true)
	h.Step(ctx)
	clk.Set(time.Unix(1700010135, 0))
	pushBreach(1700010135, 90, 50, 10, 0, true)
	h.Step(ctx)
	for _, ev := range events {
		if ev.metric == "cpu" && ev.topic == "node.threshold.resolved" {
			t.Fatalf("cpu must not resolve while in hysteresis band (90%% > 85%%): %+v", events)
		}
	}

	// 5. CPU drops to 70% (<= 85%) for 30s -> resolves!
	events = nil
	clk.Set(time.Unix(1700010140, 0))
	pushBreach(1700010140, 70, 50, 10, 0, true)
	h.Step(ctx)
	clk.Set(time.Unix(1700010175, 0))
	pushBreach(1700010175, 70, 50, 10, 0, true)
	h.Step(ctx)
	resolvedCPU := false
	for _, ev := range events {
		if ev.metric == "cpu" && ev.topic == "node.threshold.resolved" {
			resolvedCPU = true
		}
	}
	if !resolvedCPU {
		t.Fatalf("expected cpu node.threshold.resolved after 30s below 85%%, got %+v", events)
	}
}

func TestOnlineStateMachineHysteresisAndRecovery(t *testing.T) {
	clk := hostfake.NewClock(time.Unix(1700020000, 0))
	h := NewHub(10)
	h.Clock = clk
	var topics []string
	h.Alert = func(_ context.Context, ev AlertEvent) {
		topic := ev.Topic
		topics = append(topics, topic)
	}
	ctx := context.Background()

	h.IngestEnvelope(makeFastEnv("n1", 1700020000, 10, 100, 400, 0, 0))
	// T+10s -> Suspect (no offline alert yet)
	clk.Set(time.Unix(1700020010, 0))
	h.Step(ctx)
	if len(topics) != 0 {
		t.Fatalf("expected suspect state without alert, got %v", topics)
	}

	// T+20s (>15s) -> Offline alert fires once
	clk.Set(time.Unix(1700020020, 0))
	h.Step(ctx)
	if len(topics) != 1 || topics[0] != "node.offline" {
		t.Fatalf("expected node.offline, got %v", topics)
	}

	// 1st frame back does NOT immediately fire node.online (needs 2 consecutive frames)
	h.IngestEnvelope(makeFastEnv("n1", 1700020025, 10, 100, 400, 0, 0))
	if len(topics) != 1 {
		t.Fatalf("expected hysteresis before node.online on 1st frame, got %v", topics)
	}

	// 2nd consecutive frame -> node.online recovery fires!
	h.IngestEnvelope(makeFastEnv("n1", 1700020027, 10, 100, 400, 0, 0))
	if len(topics) != 2 || topics[1] != "node.online" {
		t.Fatalf("expected node.online after 2 consecutive frames, got %v", topics)
	}
}

func TestOpTopExcludesCmdlineEnvironAndWorks(t *testing.T) {
	// Structural guard: api.NodeTelemetryProcess MUST NOT carry cmdline or environ fields
	typ := reflect.TypeOf(api.NodeTelemetryProcess{})
	for i := 0; i < typ.NumField(); i++ {
		tag := typ.Field(i).Tag.Get("json")
		if tag == "cmdline" || tag == "environ" || tag == "env" || tag == "args" {
			t.Fatalf("forbidden sensitive field on NodeTelemetryProcess: %s", tag)
		}
	}

	h := NewHub(10)
	h.Clock = hostfake.NewClock(time.Unix(1700030000, 0))
	h.SampleTop = func(_ context.Context, limit int) (api.NodeTelemetryTopResult, error) {
		return api.NodeTelemetryTopResult{
			ByCPU: []api.NodeTelemetryProcess{{PID: 42, Comm: "airctl", State: "S", CPUPct: 2.5, RSSBytes: 1024, ServiceName: "web"}},
			ByMem: []api.NodeTelemetryProcess{{PID: 42, Comm: "airctl", State: "S", CPUPct: 2.5, RSSBytes: 1024, ServiceName: "web"}},
		}, nil
	}
	res, err := h.opTop(module.TypedCall[api.NodeTelemetryTopParams]{Call: &module.Call{Ctx: context.Background()}, Params: &api.NodeTelemetryTopParams{NodeID: "local", Limit: 5}})
	if err != nil {
		t.Fatal(err)
	}
	tr := res.(api.NodeTelemetryTopResult)
	if tr.NodeID != "local" || len(tr.ByCPU) != 1 || tr.ByCPU[0].ServiceName != "web" {
		t.Fatalf("unexpected opTop result: %+v", tr)
	}
}

func TestSentinelFireResolveRefireStableFingerprintAndCritical(t *testing.T) {
	m := newNodeAlertMachine()
	pol := DefaultAlertPolicy()
	pol.ForSec = 0
	pol.RecoverForSec = 0
	pol.CooldownSec = 0

	unhealthy := false
	healthy := true
	badSnap := api.NodeTelemetrySnapshot{
		Capabilities: &api.NodeTelemetryCapabilities{
			SMART: &api.NodeTelemetrySMARTCap{
				Disks: []api.NodeTelemetrySMARTDisk{{Device: "/dev/sda", Healthy: &unhealthy}},
			},
		},
	}
	okSnap := api.NodeTelemetrySnapshot{
		Capabilities: &api.NodeTelemetryCapabilities{
			SMART: &api.NodeTelemetrySMARTCap{
				Disks: []api.NodeTelemetrySMARTDisk{{Device: "/dev/sda", Healthy: &healthy}},
			},
		},
	}

	ev1 := m.evaluate("node-1", 100, 100, badSnap, pol)
	if len(ev1) != 1 || ev1[0].State != "firing" || ev1[0].Severity != "critical" || ev1[0].Fingerprint != "sentinel:node-1:smart:/dev/sda" {
		t.Fatalf("fire1 = %+v", ev1)
	}
	ev2 := m.evaluate("node-1", 110, 110, okSnap, pol)
	if len(ev2) != 1 || ev2[0].State != "resolved" || ev2[0].Fingerprint != ev1[0].Fingerprint {
		t.Fatalf("resolve = %+v", ev2)
	}
	ev3 := m.evaluate("node-1", 120, 120, badSnap, pol)
	if len(ev3) != 1 || ev3[0].State != "firing" || ev3[0].Severity != "critical" || ev3[0].Fingerprint != ev1[0].Fingerprint {
		t.Fatalf("refire = %+v", ev3)
	}
}

func TestSentinelRAIDAndZFSDegradedAlertsAndWireRoundTrip(t *testing.T) {
	m := newNodeAlertMachine()
	pol := DefaultAlertPolicy()
	pol.ForSec = 0
	pol.RecoverForSec = 0
	pol.CooldownSec = 0

	powerW := 245.5
	wearPct := 12
	capRaw, err := json.Marshal(api.NodeTelemetryCapabilities{
		GPU: &api.NodeTelemetryGPUCap{
			NodeTelemetryCapabilityState: api.NodeTelemetryCapabilityState{Status: "ready", ObservedAt: 100},
			Devices:                      []api.NodeTelemetryGPUDevice{{Name: "RTX 4090", PowerW: &powerW}},
		},
		SMART: &api.NodeTelemetrySMARTCap{
			NodeTelemetryCapabilityState: api.NodeTelemetryCapabilityState{Status: "ready", ObservedAt: 100},
			Disks:                        []api.NodeTelemetrySMARTDisk{{Device: "nvme0", WearPct: &wearPct}},
		},
		RAID: &api.NodeTelemetryRAIDCap{
			NodeTelemetryCapabilityState: api.NodeTelemetryCapabilityState{Status: "degraded", ObservedAt: 100},
			Arrays:                       []api.NodeTelemetryRAIDArray{{Name: "md0", Level: "raid1", State: "active", Degraded: true, Failed: 1}},
		},
		ZFS: &api.NodeTelemetryZFSCap{
			NodeTelemetryCapabilityState: api.NodeTelemetryCapabilityState{Status: "degraded", ObservedAt: 100},
			Pools:                        []api.NodeTelemetryZFSPool{{Name: "tank", Health: "DEGRADED", Degraded: true}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	h := NewHub(10)
	h.Clock = hostfake.NewClock(time.Unix(100, 0))
	h.IngestEnvelope(api.HostMetricsEnvelope{NodeID: "n1", Kind: "cap", TS: 100, Data: capRaw})
	snap, ok := h.Latest("n1")
	if !ok || snap.Capabilities == nil {
		t.Fatalf("expected snapshot with capabilities, got ok=%v %+v", ok, snap)
	}
	caps := snap.Capabilities
	if caps.GPU == nil || len(caps.GPU.Devices) != 1 || caps.GPU.Devices[0].PowerW == nil || *caps.GPU.Devices[0].PowerW != 245.5 {
		t.Fatalf("gpu power lost in hub ingest: %+v", caps.GPU)
	}
	if caps.SMART == nil || len(caps.SMART.Disks) != 1 || caps.SMART.Disks[0].WearPct == nil || *caps.SMART.Disks[0].WearPct != 12 {
		t.Fatalf("nvme wear lost in hub ingest: %+v", caps.SMART)
	}

	evs := m.evaluate("n1", 100, 100, snap, pol)
	if len(evs) != 2 {
		t.Fatalf("expected 2 critical alerts (raid + zfs), got %+v", evs)
	}
	fps := map[string]bool{}
	for _, ev := range evs {
		if ev.State != "firing" || ev.Severity != "critical" {
			t.Fatalf("unexpected alert: %+v", ev)
		}
		fps[ev.Fingerprint] = true
	}
	if !fps["sentinel:n1:raid:md0"] || !fps["sentinel:n1:zfs:tank"] {
		t.Fatalf("missing expected fingerprints: %+v", fps)
	}

	// Recover both RAID and ZFS
	okSnap := api.NodeTelemetrySnapshot{
		Capabilities: &api.NodeTelemetryCapabilities{
			RAID: &api.NodeTelemetryRAIDCap{Arrays: []api.NodeTelemetryRAIDArray{{Name: "md0", State: "clean", Degraded: false}}},
			ZFS:  &api.NodeTelemetryZFSCap{Pools: []api.NodeTelemetryZFSPool{{Name: "tank", Health: "ONLINE", Degraded: false}}},
		},
	}
	resEvs := m.evaluate("n1", 110, 110, okSnap, pol)
	if len(resEvs) != 2 || resEvs[0].State != "resolved" || resEvs[1].State != "resolved" {
		t.Fatalf("expected 2 resolved alerts, got %+v", resEvs)
	}
}
