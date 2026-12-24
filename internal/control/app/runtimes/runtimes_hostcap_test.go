package runtimes

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

type stubMachine struct {
	rs api.RuntimeListResult
}

func (s stubMachine) Runtimes(context.Context) (api.RuntimeListResult, error) { return s.rs, nil }
func (s stubMachine) DockerInventory(context.Context) (api.DockerInventory, error) {
	return api.DockerInventory{}, nil
}

func TestRequireHostCapabilityReady(t *testing.T) {
	m := &Module{Machine: stubMachine{rs: api.RuntimeListResult{Runtimes: map[string]api.RuntimeStatus{
		runtimes.Systemd: {State: hostcap.StateReady},
		runtimes.Docker:  {State: hostcap.StateStopped},
		runtimes.Kube:    {State: hostcap.StateNotInstalled},
	}}}}
	if err := m.requireHostCapabilityReady(context.Background(), runtimes.Systemd); err != nil {
		t.Fatalf("systemd ready: %v", err)
	}
	if err := m.requireHostCapabilityReady(context.Background(), runtimes.Docker); err == nil {
		t.Fatal("docker stopped must fail")
	}
}
