package kube

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi/spitest"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakekube"
)

// TestBackendConformance runs the shared spi/spitest.Backend contract suite
// against kube.Backend backed by fakekube.Server, plus watch expiry recovery.
func TestBackendConformance(t *testing.T) {
	s, err := fakekube.Serve(filepath.Join(t.TempDir(), "kubeconfig"), fakekube.State{
		Workloads: []fakekube.Workload{
			{Kind: "deployment", Namespace: "default", Name: "web", Replicas: 1, Image: "nginx:1"},
			{Kind: "statefulset", Namespace: "default", Name: "db", Replicas: 1, Image: "pg:16"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	b := &Backend{Kubeconfig: s.Kubeconfig, Clock: clock.System{}}
	spitest.Backend(t, b, []spi.Ref{
		{Kind: spi.RuntimeKube, Kube: &spi.KubeRef{Namespace: "default", Kind: "deployment", Name: "web", UID: fakekube.UID("deployment/default/web"), Replicas: 1}},
		{Kind: spi.RuntimeKube, Kube: &spi.KubeRef{Namespace: "default", Kind: "statefulset", Name: "db", UID: fakekube.UID("statefulset/default/db"), Replicas: 1}},
		{Kind: spi.RuntimeKube, Kube: &spi.KubeRef{Namespace: "default", Kind: "deployment", Name: "gone", UID: fakekube.UID("deployment/default/gone"), Replicas: 1}},
	})

	// Watch conformance: Watch streams updates and survives ExpireWatches
	// (410 Gone) without hanging under -race.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch, err := b.Watch(ctx)
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	for s.Watches() == 0 && ctx.Err() == nil {
		_ = s.State()
	}
	s.Update("deployment", "default", "web", func(w *fakekube.Workload) { w.Replicas = 2 })
	select {
	case ref, ok := <-ch:
		if !ok || ref.Kind != spi.RuntimeKube {
			t.Fatalf("unexpected watch ref: (%+v, ok=%v)", ref, ok)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for watch event")
	}
	s.ExpireWatches()
	cancel()
	for range ch {
	}
}
