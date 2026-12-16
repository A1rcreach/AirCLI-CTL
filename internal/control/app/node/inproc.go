package node

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// InprocPeer is a SessionPeer that calls the hub Module in-process (tests).
type InprocPeer struct {
	Hub    *Module
	NodeID string
}

func (p *InprocPeer) Heartbeat(ctx context.Context, params api.NodeHeartbeatParams) (api.NodeHeartbeatResult, error) {
	out, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeHeartbeat, &params)
	if err != nil {
		return api.NodeHeartbeatResult{}, err
	}
	return out.(api.NodeHeartbeatResult), nil
}

func (p *InprocPeer) WorkReport(ctx context.Context, params api.NodeWorkReportParams) error {
	_, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeWorkReport, &params)
	return err
}

func (p *InprocPeer) DesiredAck(ctx context.Context, params api.NodeDesiredAckParams) error {
	_, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeDesiredAck, &params)
	return err
}

func (p *InprocPeer) InventoryReport(ctx context.Context, params api.NodeInventoryReportParams) error {
	_, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeInventoryReport, &params)
	return err
}

func (p *InprocPeer) Close() error { return nil }

// SpokeDial dials in-process using the spoke's enrolled node id.
func SpokeDial(hub *Module, spoke *Module) DialFunc {
	return func(ctx context.Context, endpoint, caPEM, certPEM, keyPEM string) (SessionPeer, error) {
		var id string
		err := spoke.Store.Read(ctx, func(r Repo) error {
			h, err := r.HubGet()
			if err != nil {
				return err
			}
			id = h.NodeID
			return nil
		})
		if err != nil {
			return nil, err
		}
		return &InprocPeer{Hub: hub, NodeID: id}, nil
	}
}
