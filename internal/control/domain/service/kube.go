package service

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// KubeSpec is the Kubernetes workload a service is: its namespace, kind
// (deployment|statefulset|daemonset) and name, its UID (its identity:
// the one it had when adopted or registered) and the replicas a start
// restores (a Deployment's or StatefulSet's: the count when adopted,
// at least 1, then what scale set; a DaemonSet has none). airctl adopts
// workloads, it never creates them.
type KubeSpec struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	UID       string `json:"uid"`
	Replicas  int    `json:"replicas"`
}

// Workload kinds.
const (
	KubeDeployment  = "deployment"
	KubeStatefulSet = "statefulset"
	KubeDaemonSet   = "daemonset"
)

// MaxReplicas bounds the replicas a contract keeps (and a scale sets).
const MaxReplicas = 1000

func (k *KubeSpec) normalize() {
	switch {
	case k.Kind == KubeDaemonSet:
		k.Replicas = 0
	case k.Replicas < 1:
		k.Replicas = 1
	}
}

// validate: a workload is adopted or registered (never managed), named
// and identified.
func (k KubeSpec) validate(origin Origin) error {
	if origin == OriginManaged {
		return fault.User(fault.Invalid, "err.detail.service.aircreach_adopts_registers_kubernetes_workloads", nil, "AirCreach adopts or registers Kubernetes workloads, it never creates them")
	}
	if err := validate.KubeName(k.Namespace, "namespace"); err != nil {
		return err
	}
	if err := validate.KubeName(k.Name, "workload name"); err != nil {
		return err
	}
	if err := validate.KubeKind(k.Kind); err != nil {
		return err
	}
	if err := validate.UID(k.UID); err != nil {
		return err
	}
	switch {
	case k.Kind == KubeDaemonSet && k.Replicas != 0:
		return fault.User(fault.Invalid, "err.detail.service.daemonset_replica_count", nil, "a DaemonSet has no replica count")
	case k.Kind != KubeDaemonSet && (k.Replicas < 1 || k.Replicas > MaxReplicas):
		return fault.User(fault.Invalid, "err.detail.service.replicas_1_stop_scales_zero", map[string]string{"value": fmt.Sprint(MaxReplicas)}, "replicas must be 1 to %d (stop scales to zero)", MaxReplicas)
	}
	return nil
}
