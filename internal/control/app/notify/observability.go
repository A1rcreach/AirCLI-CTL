package notify

import (
	"context"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

var _ port.MetricsCollector = (*Module)(nil)

// CollectMetrics implements port.MetricsCollector, exposing bounded-cardinality
// notification pipeline metrics in deterministic OpenMetrics family order.
func (m *Module) CollectMetrics(ctx context.Context) []port.MetricFamily {
	snap := m.NotifyMetrics(ctx)

	states := make([]string, 0, len(snap.QueueByState))
	for s := range snap.QueueByState {
		states = append(states, s)
	}
	sort.Strings(states)
	queueSamples := make([]port.MetricSample, 0, len(states))
	for _, s := range states {
		queueSamples = append(queueSamples, port.MetricSample{
			Labels: []port.MetricLabel{{Name: "state", Value: s}},
			Value:  float64(snap.QueueByState[s]),
		})
	}

	delKeys := make([][2]string, 0, len(snap.Deliveries))
	for k := range snap.Deliveries {
		delKeys = append(delKeys, k)
	}
	sort.Slice(delKeys, func(i, j int) bool {
		if delKeys[i][0] != delKeys[j][0] {
			return delKeys[i][0] < delKeys[j][0]
		}
		return delKeys[i][1] < delKeys[j][1]
	})
	delSamples := make([]port.MetricSample, 0, len(delKeys))
	for _, k := range delKeys {
		delSamples = append(delSamples, port.MetricSample{
			Labels: []port.MetricLabel{
				{Name: "kind", Value: k[0]},
				{Name: "outcome", Value: k[1]},
			},
			Value: float64(snap.Deliveries[k]),
		})
	}

	kinds := make([]string, 0, len(snap.CircuitState))
	for k := range snap.CircuitState {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	circuitSamples := make([]port.MetricSample, 0, len(kinds))
	for _, k := range kinds {
		circuitSamples = append(circuitSamples, port.MetricSample{
			Labels: []port.MetricLabel{{Name: "kind", Value: k}},
			Value:  float64(snap.CircuitState[k]),
		})
	}

	origins := make([]string, 0, len(snap.SignalsByOrigin))
	for o := range snap.SignalsByOrigin {
		origins = append(origins, o)
	}
	sort.Strings(origins)
	originSamples := make([]port.MetricSample, 0, len(origins))
	for _, o := range origins {
		originSamples = append(originSamples, port.MetricSample{
			Labels: []port.MetricLabel{{Name: "origin", Value: o}},
			Value:  float64(snap.SignalsByOrigin[o]),
		})
	}

	return []port.MetricFamily{
		{
			Name:    "airctl_notify_queue_depth",
			Help:    "Current notification delivery queue depth by state.",
			Kind:    port.MetricGauge,
			Samples: queueSamples,
		},
		{
			Name:    "airctl_notify_dead",
			Help:    "Current dead-lettered notification deliveries.",
			Kind:    port.MetricGauge,
			Samples: []port.MetricSample{{Value: float64(snap.DeadCount)}},
		},
		{
			Name:    "airctl_notify_deliveries_total",
			Help:    "Cumulative notification deliveries by channel kind and outcome.",
			Kind:    port.MetricCounter,
			Samples: delSamples,
		},
		{
			Name:    "airctl_notify_circuit_state",
			Help:    "Maximum circuit breaker state per channel kind (0=closed, 1=half_open, 2=open).",
			Kind:    port.MetricGauge,
			Samples: circuitSamples,
		},
		{
			Name:    "airctl_notify_signals_total",
			Help:    "Cumulative alert signals ingested by origin.",
			Kind:    port.MetricCounter,
			Samples: originSamples,
		},
		{
			Name:    "airctl_notify_spoke_lag_max",
			Help:    "Maximum estimated Spoke notification lag across enrolled nodes.",
			Kind:    port.MetricGauge,
			Samples: []port.MetricSample{{Value: float64(snap.SpokeLagMax)}},
		},
		{
			Name:    "airctl_notify_spoke_overflow_nodes",
			Help:    "Number of enrolled Spoke nodes currently reporting notification outbox overflow.",
			Kind:    port.MetricGauge,
			Samples: []port.MetricSample{{Value: float64(snap.SpokeOverflowNodes)}},
		},
	}
}
