package telemetry

import (
	"context"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

func TestHubCollectMetricsSkipsOfflineAndNil(t *testing.T) {
	h := NewHub(16)
	fixed := time.Unix(1_700_000_000, 0).UTC()
	h.Clock = fixedClock{t: fixed}

	cpu := 42.5
	iowait := 3.25
	tcp := uint64(17)
	h.mu.Lock()
	h.nodes["online-node"] = &nodeState{
		nodeID:   "online-node",
		lastSeen: fixed.Unix(),
		fast: &api.NodeTelemetryFast{
			CPUPercent:   &cpu,
			CPUIOWaitPct: &iowait,
		},
		slow: &api.NodeTelemetrySlow{
			TCPEstablished: &tcp,
		},
	}
	h.nodes["offline-node"] = &nodeState{
		nodeID:   "offline-node",
		lastSeen: fixed.Unix() - offlineAfterSec - 1,
		fast: &api.NodeTelemetryFast{
			CPUPercent: &cpu,
		},
	}
	h.mu.Unlock()

	fams := h.CollectMetrics(context.Background())
	byName := map[string]port.MetricFamily{}
	for _, f := range fams {
		byName[f.Name] = f
	}
	cpuFam, ok := byName["airctl_node_cpu_percent"]
	if !ok || len(cpuFam.Samples) != 1 || cpuFam.Samples[0].Labels[0].Value != "online-node" {
		t.Fatalf("cpu family=%+v", cpuFam)
	}
	if cpuFam.Samples[0].Value != 42.5 {
		t.Fatalf("cpu value=%v", cpuFam.Samples[0].Value)
	}
	tcpFam, ok := byName["airctl_node_tcp_established"]
	if !ok || len(tcpFam.Samples) != 1 || tcpFam.Samples[0].Value != 17 {
		t.Fatalf("tcp family=%+v", tcpFam)
	}
	if _, ok := byName["airctl_node_psi_cpu_some"]; ok {
		t.Fatalf("nil psi must not export a family: %+v", byName["airctl_node_psi_cpu_some"])
	}
	for _, f := range fams {
		for _, s := range f.Samples {
			for _, l := range s.Labels {
				if l.Value == "offline-node" {
					t.Fatalf("offline node leaked into %s", f.Name)
				}
			}
		}
	}
}
