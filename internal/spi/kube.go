package spi

// Kubernetes workload kinds a service can be (host/kube).
const (
	KubeDeployment  = "deployment"
	KubeStatefulSet = "statefulset"
	KubeDaemonSet   = "daemonset"
)

// KubeRef is a workload of the host agent's cluster: its namespace, kind and
// name, its UID (its identity: a workload deleted and created again under
// the name has another) and the replica count a start restores (the
// contract's; a daemon set has none).
type KubeRef struct {
	Namespace, Kind, Name, UID string
	Replicas                   int
}

// KubeNative is a workload as the cluster reports it: Replicas is the
// count its spec asks for (a daemon set's: the nodes it should run on),
// the others the controller's status.
type KubeNative struct {
	UID, Namespace, Kind, Name          string
	Replicas, Ready, Updated, Available int
	Generation, ObservedGeneration      int64
	Images                              []string
	Selector                            string // the label selector of its pods
	Pods                                []KubePod
	// HPA names the HorizontalPodAutoscaler that sets its replicas ("" =
	// none); ManagedBy the tool keeping it converged (a GitOps marker,
	// "" = none); Helm whether Helm installed it.
	HPA, ManagedBy string
	Helm           bool
	Labels         map[string]string
	// HostPaths are the node paths its pod template mounts (hostPath
	// volumes), sorted.
	HostPaths []string
}

// KubePod is one pod of a workload.
type KubePod struct {
	Name, Phase, Node, IP string
	Ready                 bool
	Restarts              int
	// Waiting is the reason a container waits (CrashLoopBackOff,
	// ImagePullBackOff, …; "" = none waits).
	Waiting   string
	StartedAt string // RFC 3339
	// UID and ContainerIDs identify the pod's kernel cgroups for socket
	// attribution (internal SPI facts; not exposed on the wire API).
	UID          string
	ContainerIDs []string
}
