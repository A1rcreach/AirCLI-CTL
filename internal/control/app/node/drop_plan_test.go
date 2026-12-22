package node

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func TestNodeRouterDropPlanOverTunnel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var dropped []string
	spoke := &Module{
		DropPlan: func(id string) { dropped = append(dropped, id) },
	}
	hub := &Module{}
	tun := NewInprocTunnel(ctx, "spoke-1", spoke)
	defer tun.Close()
	hub.Registry().Register("spoke-1", tun)

	router := hub.Router()
	if err := router.DropPlan(ctx, "spoke-1", "plan-42"); err != nil {
		t.Fatalf("DropPlan over tunnel failed: %v", err)
	}
	if len(dropped) != 1 || dropped[0] != "plan-42" {
		t.Fatalf("expected spoke DropPlan(plan-42), got %v", dropped)
	}
	if err := router.DropPlan(ctx, "spoke-1", ""); err == nil || api.AsError(err).Code != api.CodeInvalid {
		t.Fatalf("expected CodeInvalid for empty plan id, got %v", err)
	}
}
