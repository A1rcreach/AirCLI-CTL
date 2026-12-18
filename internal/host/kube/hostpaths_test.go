package kube

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// A workload reports its pod template's hostPath volumes.
func TestObservedPaths(t *testing.T) {
	var b Backend
	o := spi.Observation{Present: true, Native: spi.Native{Kube: &spi.KubeNative{Kind: "deployment", Namespace: "ns", Name: "web", HostPaths: []string{"/data/web"}}}}
	got := b.ObservedPaths(o)
	if len(got) != 1 || got[0] != (spi.HostPath{Path: "/data/web", Kind: "hostPath", Detail: "deployment ns/web", RW: true}) {
		t.Fatalf("%+v", got)
	}
	if len(b.ObservedPaths(spi.Observation{})) != 0 {
		t.Fatal("a gone workload")
	}
}
