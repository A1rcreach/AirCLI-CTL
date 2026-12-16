package node

import (
	"context"
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

type confirmPayload struct {
	Service       string `json:"service"`
	Archive       string `json:"archive"`
	ContentSHA256 string `json:"content_sha256"`
}

// ReportRestoreConfirm tells the hub that service.restore finished for a
// staged cross-node archive. The report is persisted in ctl.db first so a
// restart can retry after the remaps sidecar is deleted. Hub mode applies
// locally; a spoke sends work.report kind "confirm".
func (m *Module) ReportRestoreConfirm(ctx context.Context, jobID, service, archive, contentSHA string, ok bool, errMsg string) error {
	if m == nil || jobID == "" {
		return nil
	}
	_ = m.FlushPendingConfirms(ctx, nil)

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

	pending := dn.PendingRestoreConfirm{
		JobID: jobID, Service: service, Archive: archive, ContentSHA256: contentSHA,
		OK: ok, Error: errMsg, UpdatedAt: m.now(),
	}
	if mode == dn.HubOn {
		pending.NodeID = "" // filled from job on deliver
	} else {
		if nodeID == "" {
			return fault.New(fault.Conflict, "not enrolled; cannot report restore confirm")
		}
		pending.NodeID = nodeID
	}
	if err := m.persistConfirm(ctx, pending); err != nil {
		return err
	}
	if err := m.deliverConfirm(ctx, pending, nil); err != nil {
		return err
	}
	return m.deleteConfirm(ctx, jobID)
}

func (m *Module) persistConfirm(ctx context.Context, p dn.PendingRestoreConfirm) error {
	return m.Store.Write(ctx, func(r Repo) error {
		return r.PendingConfirmPut(p)
	})
}

func (m *Module) deleteConfirm(ctx context.Context, jobID string) error {
	return m.Store.Write(ctx, func(r Repo) error {
		return r.PendingConfirmDelete(jobID)
	})
}

func (m *Module) deliverConfirm(ctx context.Context, p dn.PendingRestoreConfirm, peer SessionPeer) error {
	var mode dn.HubMode
	if err := m.Store.Read(ctx, func(r Repo) error {
		st, err := r.HubGet()
		if err != nil {
			return err
		}
		mode = st.Mode
		return nil
	}); err != nil {
		return err
	}
	if mode == dn.HubOn {
		return m.Store.Write(ctx, func(r Repo) error {
			j, found, err := r.RestoreGet(p.JobID)
			if err != nil {
				return err
			}
			if !found {
				// Job gone — drop pending by succeeding deliver.
				return nil
			}
			reportNode := j.TargetNodeID
			if p.NodeID != "" && p.NodeID != j.TargetNodeID {
				return fault.New(fault.Denied, "local node is not the restore target")
			}
			st, err := r.HubGet()
			if err != nil {
				return err
			}
			if st.NodeID != "" && st.NodeID != j.TargetNodeID {
				return fault.New(fault.Denied, "local node is not the restore target")
			}
			rep := &api.NodeWorkReportParams{NodeID: reportNode, WorkID: workID(p.JobID, "confirm", reportNode), OK: p.OK, Error: p.Error}
			return m.onRestoreConfirmReport(r, j, rep, m.now())
		})
	}
	payload, _ := json.Marshal(confirmPayload{Service: p.Service, Archive: p.Archive, ContentSHA256: p.ContentSHA256})
	rep := api.NodeWorkReportParams{
		NodeID: p.NodeID, WorkID: workID(p.JobID, "confirm", p.NodeID),
		OK: p.OK, Error: p.Error, PayloadJSON: string(payload),
	}
	if peer != nil {
		return peer.WorkReport(ctx, rep)
	}
	return m.sendWorkReport(ctx, rep)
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

// FlushPendingConfirms retries persisted confirm reports until the hub accepts
// them. peer is the current spoke session when non-nil; hub mode applies locally.
func (m *Module) FlushPendingConfirms(ctx context.Context, peer SessionPeer) error {
	var list []dn.PendingRestoreConfirm
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		list, err = r.PendingConfirmList()
		return err
	}); err != nil {
		return err
	}
	for _, p := range list {
		if err := m.deliverConfirm(ctx, p, peer); err != nil {
			return err
		}
		if err := m.deleteConfirm(ctx, p.JobID); err != nil {
			return err
		}
	}
	return nil
}
