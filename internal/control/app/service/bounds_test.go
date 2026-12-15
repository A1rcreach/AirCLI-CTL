package service

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
)

// The scale extension's declared bounds are the service layer's, and the
// rollback revision names a kube read as the source of its values.
func TestScaleBoundsMatchService(t *testing.T) {
	if api.KubeMaxReplicas != svc.MaxReplicas {
		t.Fatalf("api.KubeMaxReplicas %d, service.MaxReplicas %d", api.KubeMaxReplicas, svc.MaxReplicas)
	}
	d, ok := api.Extension("kube", api.ExtKubeScale)
	if !ok || len(d.Params) != 1 || *d.Params[0].Min != 1 || *d.Params[0].Max != svc.MaxReplicas {
		t.Fatalf("scale params %+v", d.Params)
	}
	h, ok := api.Extension("kube", api.ExtKubeRollback)
	if !ok || h.Params[0].From == nil {
		t.Fatalf("rollout.undo params %+v", h.Params)
	}
	src, ok := api.Extension("kube", h.Params[0].From.Read)
	if !ok || src.Write() {
		t.Fatalf("the revision source %q is not a kube read", h.Params[0].From.Read)
	}
}
