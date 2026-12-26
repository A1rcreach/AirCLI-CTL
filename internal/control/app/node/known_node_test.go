package node_test

import (
	"context"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/nodekit"
)

func TestRequireKnownNode(t *testing.T) {
	ctx := context.Background()
	clk := fixedClock{t: time.Unix(1_700_000_000, 0)}
	idgen := ids.Random{Clock: clk}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: clk}, Store: nodekit.NewStore()}
	call := nodekit.Caller(t, hub)

	// Standalone: only this host exists, addressed by the "local" alias.
	for _, id := range []string{"", dn.LocalNodeID} {
		if err := hub.RequireKnownNode(ctx, id); err != nil {
			t.Fatalf("standalone local %q: %v", id, err)
		}
	}
	if err := hub.RequireKnownNode(ctx, "ghost-node"); fault.KindOf(err) != fault.NotFound {
		t.Fatalf("standalone unknown node err=%v, want NotFound", err)
	}

	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{Listen: "127.0.0.1:0"}); err != nil {
		t.Fatal(err)
	}
	hubID := nodekit.HubStatus(t, call).NodeID
	tok, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 3})
	if err != nil {
		t.Fatal(err)
	}
	spokeID := joinNode(t, call, idgen, tok.(api.NodeTokenCreateResult).Token, "edge-known")

	for _, id := range []string{dn.LocalNodeID, hubID, spokeID} {
		if err := hub.RequireKnownNode(ctx, id); err != nil {
			t.Fatalf("known node %q: %v", id, err)
		}
	}
	for _, id := range []string{"ghost-node", "*"} {
		if err := hub.RequireKnownNode(ctx, id); fault.KindOf(err) != fault.NotFound {
			t.Fatalf("unknown node %q err=%v, want NotFound", id, err)
		}
	}

	if _, err := call(api.OpNodeRevoke, "admin", &api.NodeRevokeParams{ID: spokeID}); err != nil {
		t.Fatalf("revoke spoke: %v", err)
	}
	if err := hub.RequireKnownNode(ctx, spokeID); fault.KindOf(err) != fault.Denied {
		t.Fatalf("revoked node err=%v, want Denied", err)
	}
}
