package kube

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// A workload's ready pods of its replicas and their restarts.
func TestVitals(t *testing.T) {
	var b Backend
	o := spi.Observation{Present: true, Native: spi.Native{Kube: &spi.KubeNative{Replicas: 3, Ready: 2, Pods: []spi.KubePod{{Restarts: 1}, {Restarts: 4}}}}}
	if v := b.Vitals(o); v != (spi.Vitals{State: "2/3 ready", Restarts: 5, Running: 2, Desired: 3}) {
		t.Fatalf("%+v", v)
	}
}
