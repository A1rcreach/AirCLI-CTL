package hostcap_test

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

func TestStale(t *testing.T) {
	if !hostcap.Stale(0, 100) {
		t.Fatal("asOf 0 must be stale")
	}
	if hostcap.Stale(100, 100+hostcap.CacheTTLSec) {
		t.Fatal("exactly at TTL must still be fresh")
	}
	if !hostcap.Stale(100, 100+hostcap.CacheTTLSec+1) {
		t.Fatal("past TTL must be stale")
	}
}

func TestCatalogValidation(t *testing.T) {
	if _, err := hostcap.NewCatalog(hostcap.Descriptor{Kind: "", Domain: hostcap.DomainRuntime}); err == nil {
		t.Fatal("empty kind must fail")
	}
	if _, err := hostcap.NewCatalog(
		hostcap.Descriptor{Kind: "docker", Domain: hostcap.DomainRuntime},
		hostcap.Descriptor{Kind: "docker", Domain: hostcap.DomainRuntime},
	); err == nil {
		t.Fatal("duplicate kind must fail")
	}
}

func TestCatalogRequireReady(t *testing.T) {
	cat := hostcap.DefaultCatalog()
	snap := hostcap.Snapshot{Capabilities: []hostcap.Capability{
		{Kind: runtimes.Docker, State: hostcap.StateStopped},
		{Kind: runtimes.Systemd, State: hostcap.StateReady},
		{Kind: hostcap.TelemetrySentinel, State: hostcap.StateReady},
	}}
	if err := cat.RequireReady(snap, runtimes.Systemd); err != nil {
		t.Fatalf("systemd ready: %v", err)
	}
	if err := cat.RequireReady(snap, hostcap.TelemetrySentinel); err != nil {
		t.Fatalf("telemetry.sentinel ready: %v", err)
	}
	if err := cat.RequireReady(snap, runtimes.Docker); err == nil {
		t.Fatal("docker stopped must fail")
	}
	if err := cat.RequireReady(snap, "nope"); err == nil {
		t.Fatal("unknown kind must fail")
	}
	if err := cat.RequireReady(hostcap.Snapshot{}, runtimes.Kube); err == nil {
		t.Fatal("absent kind must fail")
	}
}

func TestDefaultCatalogMultiDomain(t *testing.T) {
	cat := hostcap.DefaultCatalog()
	d, ok := cat.Of(hostcap.TelemetrySentinel)
	if !ok {
		t.Fatal("telemetry.sentinel must be registered in DefaultCatalog")
	}
	if d.Domain != hostcap.DomainTelemetry {
		t.Fatalf("telemetry.sentinel domain=%q want %q", d.Domain, hostcap.DomainTelemetry)
	}
}

func TestCatalogExtensibilityNonRuntimeDomain(t *testing.T) {
	cat, err := hostcap.DefaultCatalog().With(
		hostcap.Descriptor{Kind: "backup.agent", Domain: hostcap.DomainBackup},
	)
	if err != nil {
		t.Fatalf("With: %v", err)
	}
	if hostcap.DefaultCatalog().Known("backup.agent") {
		t.Fatal("With must not mutate DefaultCatalog")
	}
	snap := cat.Project(map[string]hostcap.Probe{
		runtimes.Systemd:          {State: hostcap.StateReady},
		hostcap.TelemetrySentinel: {State: hostcap.StateReady},
		"backup.agent":            {State: hostcap.StateReady, Version: "1.0"},
	})
	if err := cat.RequireReady(snap, "backup.agent"); err != nil {
		t.Fatalf("backup.agent ready: %v", err)
	}
	if err := cat.RequireReady(snap, hostcap.TelemetrySentinel); err != nil {
		t.Fatalf("telemetry.sentinel ready: %v", err)
	}
	if err := cat.RequireReady(snap, runtimes.Kube); err == nil {
		t.Fatal("unprobed kube must default to not_installed and fail RequireReady")
	}
}

func TestValidateReport(t *testing.T) {
	ok := hostcap.Snapshot{Capabilities: []hostcap.Capability{
		{Kind: runtimes.Systemd, State: hostcap.StateReady},
		{Kind: runtimes.Docker, State: hostcap.StateNotInstalled},
		{Kind: hostcap.TelemetrySentinel, State: hostcap.StateReady},
	}}
	if err := hostcap.ValidateReport(ok); err != nil {
		t.Fatalf("valid: %v", err)
	}
	if err := hostcap.ValidateReport(hostcap.Snapshot{Capabilities: []hostcap.Capability{
		{Kind: runtimes.Docker, State: "bogus"},
	}}); err == nil {
		t.Fatal("bad state must fail")
	}
	if err := hostcap.ValidateReport(hostcap.Snapshot{Capabilities: []hostcap.Capability{
		{Kind: runtimes.Docker, State: hostcap.StateReady},
		{Kind: runtimes.Docker, State: hostcap.StateStopped},
	}}); err == nil {
		t.Fatal("duplicate kind must fail")
	}
	if err := hostcap.ValidateReport(hostcap.Snapshot{Capabilities: []hostcap.Capability{
		{Kind: "backup.agent", State: hostcap.StateReady},
	}}); err != nil {
		t.Fatalf("non-runtime host kinds must be allowed for future agents: %v", err)
	}
}

func TestCatalogOrder(t *testing.T) {
	cat := hostcap.DefaultCatalog()
	got := cat.Order([]hostcap.Capability{
		{Kind: "backup.agent", State: hostcap.StateReady},
		{Kind: hostcap.TelemetrySentinel, State: hostcap.StateReady},
		{Kind: runtimes.Kube, State: hostcap.StateReady},
		{Kind: runtimes.Systemd, State: hostcap.StateReady},
		{Kind: runtimes.Docker, State: hostcap.StateReady},
	})
	want := append(cat.Kinds(), "backup.agent")
	if len(got) != len(want) {
		t.Fatalf("len=%d want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Kind != want[i] {
			t.Fatalf("order[%d]=%s want %s", i, got[i].Kind, want[i])
		}
	}
}

func TestCatalogProject(t *testing.T) {
	cat := hostcap.DefaultCatalog()
	snap := cat.Project(map[string]hostcap.Probe{
		runtimes.Systemd:          {State: hostcap.StateReady, Version: "255"},
		runtimes.Docker:           {State: hostcap.StateStopped, Flavor: "podman"},
		hostcap.TelemetrySentinel: {State: hostcap.StateReady},
	})
	if len(snap.Capabilities) != len(cat.Descriptors()) {
		t.Fatalf("want %d host-capability kinds, got %+v", len(cat.Descriptors()), snap.Capabilities)
	}
	kube, ok := hostcap.OfKind(snap, runtimes.Kube)
	if !ok || kube.State != hostcap.StateNotInstalled {
		t.Fatalf("missing kube must be not_installed: %+v", kube)
	}
	docker, _ := hostcap.OfKind(snap, runtimes.Docker)
	if docker.State != hostcap.StateStopped || docker.Flavor != "podman" {
		t.Fatalf("docker probe: %+v", docker)
	}
	tel, ok := hostcap.OfKind(snap, hostcap.TelemetrySentinel)
	if !ok || tel.State != hostcap.StateReady {
		t.Fatalf("telemetry.sentinel probe: %+v", tel)
	}
}
