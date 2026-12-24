package node

import (
	"context"
	"encoding/json"

	"fmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"

	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

// HostCapabilitiesSource supplies the local live host-capability snapshot.
// Production wires Machine.Runtimes (host agent probe); tests may inject a stub.
type HostCapabilitiesSource interface {
	NodeHostCapabilities(ctx context.Context) (hostcap.Snapshot, error)
}

// RuntimeListHostCapabilities adapts api.RuntimeListResult into a Snapshot.
type RuntimeListHostCapabilities struct {
	List func(ctx context.Context) (api.RuntimeListResult, error)
}

// NodeHostCapabilities implements HostCapabilitiesSource.
func (s RuntimeListHostCapabilities) NodeHostCapabilities(ctx context.Context) (hostcap.Snapshot, error) {
	if s.List == nil {
		return hostcap.Snapshot{Capabilities: []hostcap.Capability{}}, nil
	}
	list, err := s.List(ctx)
	if err != nil {
		return hostcap.Snapshot{}, err
	}
	return SnapshotFromRuntimeList(list), nil
}

// SnapshotFromRuntimeList projects a live runtime probe into the host
// capability snapshot. Only kinds declared HostCapability in the runtime
// table are included, in table order.
func SnapshotFromRuntimeList(list api.RuntimeListResult) hostcap.Snapshot {
	caps := make([]hostcap.Capability, 0, len(runtimes.All))
	for _, d := range runtimes.All {
		if !d.HostCapability {
			continue
		}
		st, ok := list.Runtimes[d.Kind]
		if !ok {
			caps = append(caps, hostcap.Capability{Kind: d.Kind, State: hostcap.StateNotInstalled})
			continue
		}
		c := hostcap.Capability{
			Kind: d.Kind, State: st.State, Version: st.Version,
			Endpoint: st.Endpoint, Flavor: st.Flavor,
			ReasonKey: st.Reason.Key, ReasonArgs: st.Reason.Args,
		}
		if c.State == "" {
			c.State = hostcap.StateNotInstalled
		}
		caps = append(caps, c)
	}
	return hostcap.Snapshot{Capabilities: caps}
}

// DecodeHostCapabilitiesJSON parses a cached snapshot JSON.
func DecodeHostCapabilitiesJSON(raw string) (hostcap.Snapshot, error) {
	if raw == "" {
		return hostcap.Snapshot{Capabilities: []hostcap.Capability{}}, nil
	}
	var wire apiHostCapabilitiesWire
	if err := json.Unmarshal([]byte(raw), &wire); err != nil {
		return hostcap.Snapshot{}, fault.User(fault.Invalid, "err.detail.host.capabilities_json", nil, "host capabilities json: %s", err.Error())
	}
	caps := make([]hostcap.Capability, 0, len(wire.Capabilities))
	for _, c := range wire.Capabilities {
		caps = append(caps, hostcap.Capability{
			Kind: c.Kind, State: c.State, Version: c.Version,
			Endpoint: c.Endpoint, Flavor: c.Flavor,
			ReasonKey: c.Reason.Key, ReasonArgs: c.Reason.Args,
		})
	}
	return hostcap.Snapshot{Capabilities: caps}, nil
}

type apiHostCapabilitiesWire struct {
	Capabilities []api.HostCapability `json:"capabilities"`
}

func encodeHostCapabilitiesJSON(snap hostcap.Snapshot) (string, error) {
	if snap.Capabilities == nil {
		snap.Capabilities = []hostcap.Capability{}
	}
	wire := apiHostCapabilitiesWire{Capabilities: make([]api.HostCapability, 0, len(snap.Capabilities))}
	for _, c := range snap.Capabilities {
		wire.Capabilities = append(wire.Capabilities, toAPIHostCapability(c))
	}
	b, err := json.Marshal(wire)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func toAPIHostCapability(c hostcap.Capability) api.HostCapability {
	return api.HostCapability{
		Kind: c.Kind, State: c.State, Version: c.Version,
		Endpoint: c.Endpoint, Flavor: c.Flavor,
		Reason: api.Text{Key: c.ReasonKey, Args: c.ReasonArgs},
	}
}

func hostCapabilitiesFromNode(n dn.Node, now int64) ([]api.HostCapability, int64, bool) {
	snap, err := DecodeHostCapabilitiesJSON(n.HostCapabilitiesJSON)
	if err != nil {
		return []api.HostCapability{}, n.HostCapabilitiesAsOf, true
	}
	out := make([]api.HostCapability, 0, len(snap.Capabilities))
	for _, c := range snap.Capabilities {
		out = append(out, toAPIHostCapability(c))
	}
	return out, n.HostCapabilitiesAsOf, hostcap.Stale(n.HostCapabilitiesAsOf, now)
}

func (m *Module) encodeHostCapabilitiesJSON(ctx context.Context) (string, error) {
	snap := hostcap.Snapshot{Capabilities: []hostcap.Capability{}}
	if m != nil && m.HostCapabilities != nil {
		got, err := m.HostCapabilities.NodeHostCapabilities(ctx)
		if err != nil {
			return "", err
		}
		snap = got
	}
	return encodeHostCapabilitiesJSON(snap)
}

// PushHostCapabilities reports the local live snapshot to the hub. Generation
// or report failures are ignored: heartbeat and work delivery must continue.
func (m *Module) PushHostCapabilities(ctx context.Context, peer SessionPeer, nodeID string) {
	if m == nil || peer == nil || nodeID == "" {
		return
	}
	raw, err := m.encodeHostCapabilitiesJSON(ctx)
	if err != nil || raw == "" {
		return
	}
	_ = peer.HostCapabilitiesReport(ctx, api.NodeHostCapabilitiesReportParams{
		NodeID: nodeID, HostCapabilitiesJSON: raw,
	})
}

func (m *Module) hostCapabilitiesReport(c module.TypedCall[api.NodeHostCapabilitiesReportParams]) (any, error) {
	p := c.Params
	snap, err := DecodeHostCapabilitiesJSON(p.HostCapabilitiesJSON)
	if err != nil {
		return nil, err
	}
	if err := hostcap.ValidateReport(snap); err != nil {
		return nil, err
	}
	// Re-encode in canonical ordered form so the cache is stable.
	snap.Capabilities = hostcap.OrderByRuntimeTable(snap.Capabilities)
	raw, err := encodeHostCapabilitiesJSON(snap)
	if err != nil {
		return nil, err
	}
	now := m.now()
	err = m.Store.Write(c.Ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(p.NodeID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": fmt.Sprint(p.NodeID)}, "node %s not found", p.NodeID)
		}
		if n.Status == dn.StatusRevoked {
			return fault.User(fault.Denied, "err.detail.node.revoked", nil, "node revoked")
		}
		n.HostCapabilitiesJSON = raw
		n.HostCapabilitiesAsOf = now
		return r.NodePut(n)
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}
