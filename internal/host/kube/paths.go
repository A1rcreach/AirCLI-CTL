package kube

// The Kubernetes REST API groups the backend reads and writes, each at
// the cluster's own group/version path (the only versioned strings in the
// repository: they are the cluster's, see archtest versionPaths).
const (
	coreAPI       = "/api/v1"
	appsAPI       = "/apis/apps/v1"
	autoscaleAPI  = "/apis/autoscaling/v2"
	networkingAPI = "/apis/networking.k8s.io/v1"
	metricsAPI    = "/apis/metrics.k8s.io/v1beta1"
)
