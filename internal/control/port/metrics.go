package port

import "context"

// MetricKind is the OpenMetrics / Prometheus exposition type of a metric family.
type MetricKind string

const (
	MetricGauge   MetricKind = "gauge"
	MetricCounter MetricKind = "counter"
)

// MetricLabel is one key=value pair attached to a MetricSample.
type MetricLabel struct {
	Name  string
	Value string
}

// MetricSample is one bounded-cardinality observation in a MetricFamily.
type MetricSample struct {
	Labels []MetricLabel
	Value  float64
}

// MetricFamily is a protocol-agnostic exposition family rendered by the server's
// OpenMetrics endpoint without coupling the server to business modules.
type MetricFamily struct {
	Name    string
	Help    string
	Kind    MetricKind
	Samples []MetricSample
}

// MetricsCollector is implemented by control-plane modules that expose
// bounded-cardinality operational metrics on /metrics.
type MetricsCollector interface {
	CollectMetrics(ctx context.Context) []MetricFamily
}
