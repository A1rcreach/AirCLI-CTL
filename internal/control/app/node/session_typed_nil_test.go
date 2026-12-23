package node

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func TestCallSessionTypedNilParams(t *testing.T) {
	bound, called := false, false
	var nilP *api.NodeHeartbeatParams
	_, err := callSession(context.Background(), nilP,
		func(p *api.NodeHeartbeatParams) { bound = true; p.NodeID = "n" },
		func(c module.TypedCall[api.NodeHeartbeatParams]) (any, error) { called = true; return nil, nil })
	if fault.KindOf(err) != fault.Internal {
		t.Fatalf("typed-nil params err=%v kind=%v, want fault.Internal", err, fault.KindOf(err))
	}
	if bound || called {
		t.Fatal("bind/handler must not run with typed-nil params")
	}

	_, err = callSession[api.NodeHeartbeatParams, any](context.Background(), nil, nil,
		func(c module.TypedCall[api.NodeHeartbeatParams]) (any, error) { return nil, nil })
	if fault.KindOf(err) != fault.Internal {
		t.Fatalf("untyped nil params err=%v, want fault.Internal", err)
	}

	got, err := callSession(context.Background(), &api.NodeHeartbeatParams{},
		func(p *api.NodeHeartbeatParams) { p.NodeID = "n-1" },
		func(c module.TypedCall[api.NodeHeartbeatParams]) (any, error) { return c.Params.NodeID, nil })
	if err != nil || got != "n-1" {
		t.Fatalf("valid params: got=(%v, %v)", got, err)
	}
}

func TestSessionCallTypedNilParamsNoPanic(t *testing.T) {
	m := &Module{}
	var nilP *api.NodeHeartbeatParams
	_, err := m.SessionCall(context.Background(), "n-1", api.OpNodeHeartbeat, nilP)
	if fault.KindOf(err) != fault.Internal {
		t.Fatalf("typed-nil params err=%v kind=%v, want fault.Internal", err, fault.KindOf(err))
	}
}
