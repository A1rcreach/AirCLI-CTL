package service

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

func TestServiceOpsDeclareHostCap(t *testing.T) {
	w := newWorld(t)
	ops := make(map[api.Op]module.OpDef)
	for _, def := range w.m.Ops() {
		ops[def.Op] = def
	}

	// Non-gated ops must not declare HostCap.
	for _, op := range []api.Op{api.OpServiceCreate, api.OpServiceDelete, api.OpServiceDesiredStateSet, api.OpServiceList, api.OpServiceShow} {
		if ops[op].HostCap != nil {
			t.Fatalf("op %s must not declare HostCap", op)
		}
	}

	// Static Docker gate on compose.import and all service.ext.<runtime>.* ops.
	kind, err := ops[api.OpServiceComposeImport].HostCap(context.Background(), &module.Call{})
	if err != nil || kind != runtimes.Docker {
		t.Fatalf("compose.import HostCap = (%q, %v), want (%q, nil)", kind, err, runtimes.Docker)
	}
	for _, d := range api.Extensions {
		if d.PlanOnly || d.Scope != api.ExtScopeService {
			continue
		}
		def := ops[d.Op()]
		if def.HostCap == nil {
			t.Fatalf("service ext %s must declare HostCap", d.Op())
		}
		k, err := def.HostCap(context.Background(), &module.Call{})
		if err != nil || k != d.Runtime {
			t.Fatalf("service ext %s HostCap = (%q, %v), want (%q, nil)", d.Op(), k, err, d.Runtime)
		}
	}

	// Dynamic resolution: systemd backup needs no engine capability; docker backup requires docker.
	sdRec := svc.Record{
		Origin: svc.OriginManaged,
		Spec:   svc.Spec{Name: "web", Runtime: svc.RuntimeSpec{Kind: svc.RuntimeSystemd, Systemd: &svc.SystemdSpec{}}},
	}
	dkRec := svc.Record{
		Origin: svc.OriginManaged,
		Spec:   svc.Spec{Name: "app", Runtime: svc.RuntimeSpec{Kind: svc.RuntimeDocker, Docker: &svc.DockerSpec{Container: "app"}}},
	}
	w.store.services["web"] = sdRec
	w.store.services["app"] = dkRec

	if k, err := ops[api.OpServiceBackup].HostCap(context.Background(), &module.Call{Params: &api.ServiceBackupParams{Name: "web"}}); err != nil || k != "" {
		t.Fatalf("systemd backup must not require host cap, got (%q, %v)", k, err)
	}
	if k, err := ops[api.OpServiceBackup].HostCap(context.Background(), &module.Call{Params: &api.ServiceBackupParams{Name: "app"}}); err != nil || k != runtimes.Docker {
		t.Fatalf("docker backup must require docker, got (%q, %v)", k, err)
	}
	if k, err := ops[api.OpServiceStart].HostCap(context.Background(), &module.Call{Params: &api.NameParams{Name: "web"}}); err != nil || k != runtimes.Systemd {
		t.Fatalf("systemd start must require systemd, got (%q, %v)", k, err)
	}
	if k, err := ops[api.OpServiceStart].HostCap(context.Background(), &module.Call{Params: &api.NameParams{Name: "missing"}}); err != nil || k != "" {
		t.Fatalf("missing service must yield empty cap so handler returns NotFound, got (%q, %v)", k, err)
	}
}
