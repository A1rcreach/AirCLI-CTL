package node_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/nodekit"
)

type stubInventory struct {
	sum nodemod.InventorySummary
	err error
}

func (s stubInventory) NodeInventorySummary(context.Context) (nodemod.InventorySummary, error) {
	return s.sum, s.err
}

type failPeer struct {
	nodemod.InprocPeer
	failInv  bool
	invCalls int
}

func (p *failPeer) InventoryReport(ctx context.Context, params api.NodeInventoryReportParams) error {
	p.invCalls++
	if p.failInv {
		return errors.New("inventory transport down")
	}
	return p.InprocPeer.InventoryReport(ctx, params)
}

func TestRemoteInventoryReportAfterHeartbeat(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	tok, _ := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "reusable", Uses: 3})
	edgeID := joinNode(t, call, idgen, tok.(api.NodeTokenCreateResult).Token, "edge")

	edgeStore := nodekit.NewStore()
	want := nodemod.InventorySummary{Services: []nodemod.InventoryService{{
		Name: "web", Kind: "app", Runtime: "docker", Origin: "managed", Installed: true, Phase: "running", Ports: []int{8080},
	}}}
	edge := &nodemod.Module{
		Env: hub.Env, Store: edgeStore,
		Inventory: stubInventory{sum: want},
	}
	enrollSpokeAs(t, hub, edge, edgeID)
	if err := driveNode(t, hub, edge, edgeID); err != nil {
		t.Fatal(err)
	}

	show, err := call(api.OpNodeShow, "admin", &api.NodeShowParams{ID: edgeID})
	if err != nil {
		t.Fatal(err)
	}
	got := show.(api.NodeShowResult)
	if got.Node.InventoryAsOf == 0 {
		t.Fatal("want inventory_as_of set after heartbeat")
	}
	var sum nodemod.InventorySummary
	if err := json.Unmarshal([]byte(got.InventoryJSON), &sum); err != nil {
		t.Fatal(err)
	}
	if len(sum.Services) != 1 || sum.Services[0].Name != "web" || sum.Services[0].Phase != "running" || !sum.Services[0].Installed {
		t.Fatalf("want web running installed got %+v", sum)
	}
}

func TestHubLocalInventorySameGenerator(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	want := nodemod.InventorySummary{Services: []nodemod.InventoryService{{
		Name: "api", Kind: "app", Runtime: "docker", Origin: "managed", Installed: true, Phase: "stopped",
	}}}
	hub := &nodemod.Module{
		Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore,
		Inventory: stubInventory{sum: want},
	}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	hubID := nodekit.HubStatus(t, call).NodeID
	if err := driveNode(t, hub, hub, hubID); err != nil {
		t.Fatal(err)
	}
	show, err := call(api.OpNodeShow, "admin", &api.NodeShowParams{ID: hubID})
	if err != nil {
		t.Fatal(err)
	}
	got := show.(api.NodeShowResult)
	if got.Node.InventoryAsOf == 0 {
		t.Fatal("hub local inventory_as_of missing")
	}
	var sum nodemod.InventorySummary
	if err := json.Unmarshal([]byte(got.InventoryJSON), &sum); err != nil {
		t.Fatal(err)
	}
	if len(sum.Services) != 1 || sum.Services[0].Name != "api" || sum.Services[0].Phase != "stopped" {
		t.Fatalf("hub local must use same summary shape got %+v json=%s", sum, got.InventoryJSON)
	}
	if got.InventoryJSON == "" || got.InventoryJSON[0] != '{' {
		t.Fatal("placeholder role=hub must not be used")
	}
	var raw map[string]any
	_ = json.Unmarshal([]byte(got.InventoryJSON), &raw)
	if _, ok := raw["role"]; ok {
		t.Fatalf("must not emit hub placeholder role: %s", got.InventoryJSON)
	}
}

func TestInventoryFailureDoesNotBlockHeartbeat(t *testing.T) {
	hubStore := nodekit.NewStore()
	idgen := ids.Random{Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}
	hub := &nodemod.Module{Env: module.Env{IDs: idgen, Clock: fixedClock{t: time.Unix(1_700_000_000, 0)}}, Store: hubStore}
	call := nodekit.Caller(t, hub)
	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	tok, _ := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "once"})
	edgeID := joinNode(t, call, idgen, tok.(api.NodeTokenCreateResult).Token, "edge")

	edge := &nodemod.Module{
		Env: hub.Env, Store: nodekit.NewStore(),
		Inventory: stubInventory{err: errors.New("list services failed")},
	}
	enrollSpokeAs(t, hub, edge, edgeID)
	// generation failure: PushInventory no-ops; heartbeat still works via driveNode
	if err := driveNode(t, hub, edge, edgeID); err != nil {
		t.Fatalf("heartbeat must succeed when inventory generation fails: %v", err)
	}
	var asOf int64
	_ = hubStore.Read(context.Background(), func(r port.NodeRepo) error {
		n, ok, err := r.NodeGet(edgeID)
		if !ok {
			t.Fatal("missing node")
		}
		asOf = n.InventoryAsOf
		return err
	})
	if asOf != 0 {
		t.Fatalf("failed generation must not update inventory_as_of, got %d", asOf)
	}

	// report transport failure: still continue heartbeat
	edge.Inventory = stubInventory{sum: nodemod.InventorySummary{Services: []nodemod.InventoryService{{Name: "x", Kind: "app", Runtime: "docker", Origin: "managed"}}}}
	peer := &failPeer{InprocPeer: nodemod.InprocPeer{Hub: hub, NodeID: edgeID}, failInv: true}
	edge.PushInventory(context.Background(), peer, edgeID)
	if peer.invCalls != 1 {
		t.Fatalf("want one inventory attempt got %d", peer.invCalls)
	}
	if _, err := peer.Heartbeat(context.Background(), api.NodeHeartbeatParams{NodeID: edgeID}); err != nil {
		t.Fatalf("heartbeat after inventory transport failure: %v", err)
	}
}

func TestServiceListInventoryAdapter(t *testing.T) {
	src := nodemod.ServiceListInventory{List: func(context.Context) (api.ServiceListResult, error) {
		return api.ServiceListResult{Services: []api.ServiceInfo{{
			Name: "db", Kind: "app", Runtime: "docker", Origin: "managed", Installed: true, Phase: "running", Ports: []int{5432},
		}}}, nil
	}}
	sum, err := src.NodeInventorySummary(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(sum.Services) != 1 || sum.Services[0].Name != "db" || sum.Services[0].Ports[0] != 5432 {
		t.Fatalf("%+v", sum)
	}
}
