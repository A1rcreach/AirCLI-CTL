package node

import (
	"context"
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

type pendingConfirm struct {
	JobID, Service, Archive, ContentSHA, NodeID string
	OK                                          bool
	Error                                       string
}

type confirmPayload struct {
	Service       string `json:"service"`
	Archive       string `json:"archive"`
	ContentSHA256 string `json:"content_sha256"`
}

// ReportRestoreConfirm tells the hub that service.restore finished for a
// staged cross-node archive. Hub mode updates the job locally; an enrolled
// spoke sends node.session.work.report with work kind "confirm".
func (m *Module) ReportRestoreConfirm(ctx context.Context, jobID, service, archive, contentSHA string, ok bool, errMsg string) error {
	if m == nil || jobID == "" {
		return nil
	}
	var mode dn.HubMode
	var nodeID string
	if err := m.Store.Read(ctx, func(r Repo) error {
		st, err := r.HubGet()
		if err != nil {
			return err
		}
		mode, nodeID = st.Mode, st.NodeID
		return nil
	}); err != nil {
		return err
	}
	if mode == dn.HubOn {
		return m.Store.Write(ctx, func(r Repo) error {
			j, found, err := r.RestoreGet(jobID)
			if err != nil {
				return err
			}
			if !found {
				return fault.New(fault.NotFound, "restore %s not found", jobID)
			}
			reportNode := j.TargetNodeID
			if nodeID != "" && nodeID != j.TargetNodeID {
				return fault.New(fault.Denied, "local node is not the restore target")
			}
			p := &api.NodeWorkReportParams{NodeID: reportNode, WorkID: workID(jobID, "confirm", reportNode), OK: ok, Error: errMsg}
			return m.onRestoreConfirmReport(r, j, p, m.now())
		})
	}
	if nodeID == "" {
		return fault.New(fault.Conflict, "not enrolled; cannot report restore confirm")
	}
	payload, _ := json.Marshal(confirmPayload{Service: service, Archive: archive, ContentSHA256: contentSHA})
	rep := api.NodeWorkReportParams{
		NodeID: nodeID, WorkID: workID(jobID, "confirm", nodeID),
		OK: ok, Error: errMsg, PayloadJSON: string(payload),
	}
	if err := m.sendWorkReport(ctx, rep); err != nil {
		m.queueConfirm(pendingConfirm{
			JobID: jobID, Service: service, Archive: archive, ContentSHA: contentSHA,
			NodeID: nodeID, OK: ok, Error: errMsg,
		})
		return err
	}
	return nil
}

func (m *Module) queueConfirm(p pendingConfirm) {
	m.confirmMu.Lock()
	defer m.confirmMu.Unlock()
	m.pendingConfirms = append(m.pendingConfirms, p)
}

func (m *Module) takePendingConfirms() []pendingConfirm {
	m.confirmMu.Lock()
	defer m.confirmMu.Unlock()
	out := m.pendingConfirms
	m.pendingConfirms = nil
	return out
}

func (m *Module) sendWorkReport(ctx context.Context, rep api.NodeWorkReportParams) error {
	if m.OutboundDial == nil {
		return fault.New(fault.Conflict, "outbound dial not configured")
	}
	var endpoint, ca, cert, key string
	if err := m.Store.Read(ctx, func(r Repo) error {
		st, err := r.HubGet()
		if err != nil {
			return err
		}
		if st.HubEndpoint == "" || st.CACertPEM == "" || st.NodeCertPEM == "" || st.NodeKeyPEM == "" {
			return fault.New(fault.Conflict, "spoke not enrolled")
		}
		endpoint, ca, cert, key = st.HubEndpoint, st.CACertPEM, st.NodeCertPEM, st.NodeKeyPEM
		return nil
	}); err != nil {
		return err
	}
	peer, err := m.OutboundDial(ctx, endpoint, ca, cert, key)
	if err != nil {
		return err
	}
	defer peer.Close()
	return peer.WorkReport(ctx, rep)
}

// FlushPendingConfirms sends queued confirm reports (called from SpokeLoop).
func (m *Module) FlushPendingConfirms(ctx context.Context, peer SessionPeer) error {
	for _, p := range m.takePendingConfirms() {
		payload, _ := json.Marshal(confirmPayload{Service: p.Service, Archive: p.Archive, ContentSHA256: p.ContentSHA})
		rep := api.NodeWorkReportParams{
			NodeID: p.NodeID, WorkID: workID(p.JobID, "confirm", p.NodeID),
			OK: p.OK, Error: p.Error, PayloadJSON: string(payload),
		}
		if err := peer.WorkReport(ctx, rep); err != nil {
			m.queueConfirm(p)
			return err
		}
	}
	return nil
}
