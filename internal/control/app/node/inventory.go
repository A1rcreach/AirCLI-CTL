package node

import (
	"context"
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// InventorySummary is the non-authoritative directory snapshot a node
// pushes with node.inventory.report. Local service records remain
// authoritative; the hub only caches this JSON and inventory_as_of.
type InventorySummary struct {
	Services []InventoryService `json:"services"`
}

// InventoryService is one managed/adopted/registered service on the node.
type InventoryService struct {
	Name      string `json:"name"`
	Home      string `json:"home,omitempty"`
	Group     string `json:"group,omitempty"`
	Runtime   string `json:"runtime"`
	Origin    string `json:"origin"`
	Installed bool   `json:"installed"`
	Phase     string `json:"phase,omitempty"`
	Ports     []int  `json:"ports,omitempty"`
}

// InventorySource supplies the local control-plane facts for InventorySummary.
// Production wires the service module list view; tests may inject a stub.
type InventorySource interface {
	NodeInventorySummary(ctx context.Context) (InventorySummary, error)
}

// ServiceListInventory adapts api.ServiceListResult into InventorySummary.
type ServiceListInventory struct {
	List func(ctx context.Context) (api.ServiceListResult, error)
}

// NodeInventorySummary implements InventorySource.
func (s ServiceListInventory) NodeInventorySummary(ctx context.Context) (InventorySummary, error) {
	if s.List == nil {
		return InventorySummary{Services: []InventoryService{}}, nil
	}
	list, err := s.List(ctx)
	if err != nil {
		return InventorySummary{}, err
	}
	out := InventorySummary{Services: make([]InventoryService, 0, len(list.Services))}
	for _, si := range list.Services {
		out.Services = append(out.Services, InventoryService{
			Name: si.Name, Home: si.Home, Group: si.Group, Runtime: si.Runtime, Origin: si.Origin,
			Installed: si.Installed, Phase: si.Phase, Ports: si.Ports,
		})
	}
	return out, nil
}

// encodeInventoryJSON builds the snapshot string. Nil Inventory yields
// {"services":[]}. Generation errors are returned to the caller.
func (m *Module) encodeInventoryJSON(ctx context.Context) (string, error) {
	sum := InventorySummary{Services: []InventoryService{}}
	if m != nil && m.Inventory != nil {
		got, err := m.Inventory.NodeInventorySummary(ctx)
		if err != nil {
			return "", err
		}
		sum = got
		if sum.Services == nil {
			sum.Services = []InventoryService{}
		}
	}
	b, err := json.Marshal(sum)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// PushInventory reports the local snapshot to the hub via peer. Generation
// or report failures are ignored: heartbeat and work delivery must continue.
func (m *Module) PushInventory(ctx context.Context, peer SessionPeer, nodeID string) {
	if m == nil || peer == nil || nodeID == "" {
		return
	}
	raw, err := m.encodeInventoryJSON(ctx)
	if err != nil || raw == "" {
		return
	}
	_ = peer.InventoryReport(ctx, api.NodeInventoryReportParams{NodeID: nodeID, InventoryJSON: raw})
}
