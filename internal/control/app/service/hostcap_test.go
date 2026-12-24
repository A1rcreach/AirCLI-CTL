package service

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

func TestRequireHostCapabilityReady(t *testing.T) {
	ma := &machine{obs: map[string]api.ServiceObservation{}, units: map[string]bool{}, runtimes: &api.RuntimeListResult{Runtimes: map[string]api.RuntimeStatus{
		runtimes.Systemd: {State: hostcap.StateReady},
		runtimes.Docker:  {State: hostcap.StateStopped},
		runtimes.Kube:    {State: hostcap.StateNotInstalled},
	}}}
	m := &Module{Machine: ma}
	if err := m.requireHostCapabilityReady(context.Background(), runtimes.Systemd); err != nil {
		t.Fatalf("systemd ready: %v", err)
	}
	if err := m.requireHostCapabilityReady(context.Background(), runtimes.Docker); err == nil {
		t.Fatal("docker stopped must fail")
	}
	if err := m.requireHostCapabilityReady(context.Background(), runtimes.Kube); err == nil {
		t.Fatal("kube not_installed must fail")
	}
}
