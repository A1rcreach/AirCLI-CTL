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

func TestRequireReady(t *testing.T) {
	snap := hostcap.Snapshot{Capabilities: []hostcap.Capability{
		{Kind: runtimes.Docker, State: hostcap.StateStopped},
		{Kind: runtimes.Systemd, State: hostcap.StateReady},
	}}
	if err := hostcap.RequireReady(snap, runtimes.Systemd); err != nil {
		t.Fatalf("systemd ready: %v", err)
	}
	if err := hostcap.RequireReady(snap, runtimes.Docker); err == nil {
		t.Fatal("docker stopped must fail")
	}
	if err := hostcap.RequireReady(snap, "nope"); err == nil {
		t.Fatal("unknown kind must fail")
	}
	if err := hostcap.RequireReady(hostcap.Snapshot{}, runtimes.Kube); err == nil {
		t.Fatal("absent kind must fail")
	}
}

func TestValidateReport(t *testing.T) {
	ok := hostcap.Snapshot{Capabilities: []hostcap.Capability{
		{Kind: runtimes.Systemd, State: hostcap.StateReady},
		{Kind: runtimes.Docker, State: hostcap.StateNotInstalled},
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

func TestOrderByRuntimeTable(t *testing.T) {
	got := hostcap.OrderByRuntimeTable([]hostcap.Capability{
		{Kind: runtimes.Kube, State: hostcap.StateReady},
		{Kind: runtimes.Systemd, State: hostcap.StateReady},
		{Kind: runtimes.Docker, State: hostcap.StateReady},
	})
	want := runtimes.Kinds()
	if len(got) != len(want) {
		t.Fatalf("len=%d want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].Kind != want[i] {
			t.Fatalf("order[%d]=%s want %s", i, got[i].Kind, want[i])
		}
	}
}

func TestSnapshotFromProbes(t *testing.T) {
	snap := hostcap.SnapshotFromProbes(map[string]hostcap.Probe{
		runtimes.Systemd: {State: hostcap.StateReady, Version: "255"},
		runtimes.Docker:  {State: hostcap.StateStopped, Flavor: "podman"},
	})
	if len(snap.Capabilities) != 3 {
		t.Fatalf("want all host-capability kinds, got %+v", snap.Capabilities)
	}
	kube, ok := hostcap.OfKind(snap, runtimes.Kube)
	if !ok || kube.State != hostcap.StateNotInstalled {
		t.Fatalf("missing kube must be not_installed: %+v", kube)
	}
	docker, _ := hostcap.OfKind(snap, runtimes.Docker)
	if docker.State != hostcap.StateStopped || docker.Flavor != "podman" {
		t.Fatalf("docker probe: %+v", docker)
	}
}
