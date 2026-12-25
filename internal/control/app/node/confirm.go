package node

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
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
		st, err := m.hubGet(r)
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
		if nodeID == "" {
			return fault.User(fault.Conflict, "err.detail.node.hub_local_node_id_missing_report", nil, "hub local node_id missing; cannot report restore confirm")
		}
		pending.NodeID = nodeID
	} else {
		if nodeID == "" {
			return fault.User(fault.Conflict, "err.detail.node.not_enrolled_cannot_report_restore_confirm", nil, "not enrolled; cannot report restore confirm")
		}
		pending.NodeID = nodeID
	}
	if err := m.persistConfirm(ctx, pending); err != nil {
		return err
	}
	if err := m.deliverConfirm(ctx, pending, nil); err != nil {
		hubReject, temporary := classifyConfirmDeliverErr(err)
		if hubReject && !temporary {
			_ = m.deleteConfirm(ctx, jobID)
		}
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
		st, err := m.hubGet(r)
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
				return nil
			}
			reportNode := j.TargetNodeID
			if p.NodeID != "" && p.NodeID != j.TargetNodeID {
				return fault.User(fault.Denied, "err.detail.node.local_node_restore_target", nil, "local node is not the restore target")
			}
			st, err := r.HubGet()
			if err != nil {
				return err
			}
			if st.NodeID != "" && st.NodeID != j.TargetNodeID {
				return fault.User(fault.Denied, "err.detail.node.local_node_restore_target", nil, "local node is not the restore target")
			}
			rep := &api.NodeWorkReportParams{NodeID: reportNode, JobID: p.JobID, Kind: string(dn.WorkRestoreConfirm), OK: p.OK, Error: p.Error}
			return m.onRestoreConfirmReport(r, j, rep, m.now())
		})
	}
	payload, _ := json.Marshal(confirmPayload{Service: p.Service, Archive: p.Archive, ContentSHA256: p.ContentSHA256})
	rep := api.NodeWorkReportParams{
		NodeID: p.NodeID, JobID: p.JobID, Kind: string(dn.WorkRestoreConfirm),
		OK: p.OK, Error: p.Error, PayloadJSON: string(payload),
	}
	if peer != nil {
		return peer.WorkReport(ctx, rep)
	}
	return m.sendWorkReport(ctx, rep)
}

func (m *Module) sendWorkReport(ctx context.Context, rep api.NodeWorkReportParams) error {
	if m.OutboundDial == nil {
		return fault.User(fault.Conflict, "err.detail.node.outbound_dial_not_configured", nil, "outbound dial not configured")
	}
	var endpoint, ca, cert, key string
	if err := m.Store.Read(ctx, func(r Repo) error {
		st, err := m.hubGet(r)
		if err != nil {
			return err
		}
		if st.HubEndpoint == "" || st.CACertPEM == "" || st.NodeCertPEM == "" || st.NodeKeyPEM == "" {
			return fault.User(fault.Conflict, "err.detail.node.spoke_not_enrolled", nil, "spoke not enrolled")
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

// classifyConfirmDeliverErr separates Hub business answers from transport
// failures. hubReject means the Hub processed the request and answered with
// a typed error (or in-process fault). temporary means the same confirm may
// succeed later (e.g. target not staged yet) and must stay queued without
// blocking the session. permanent hub rejects are dropped from the queue.
func classifyConfirmDeliverErr(err error) (hubReject, temporary bool) {
	if err == nil {
		return false, false
	}
	code := module.Code(err)
	var ae *api.Error
	hasAPI := errors.As(err, &ae)
	kind := fault.KindOf(err)
	if !hasAPI && kind == "" && code == api.CodeInternal {
		// Plain dial/IO error — not a Hub business answer.
		return false, false
	}
	if hasAPI || kind != "" {
		switch {
		case code == api.CodeConflict || kind == fault.Conflict:
			// e.g. "not staged for confirm" — retry after stage catches up.
			return true, true
		case code == api.CodeDenied || code == api.CodeNotFound || code == api.CodeInvalid ||
			kind == fault.Denied || kind == fault.NotFound || kind == fault.Invalid:
			return true, false
		case code == api.CodeUnavailable:
			return false, false
		default:
			// Structured Hub answer we do not treat as permanent.
			return true, true
		}
	}
	return false, false
}

// FlushPendingConfirms retries persisted confirm reports. Hub rejects never
// abort the flush or the spoke session: temporary ones stay queued, permanent
// ones are deleted. Only a transport failure is returned (caller may reconnect).
func (m *Module) FlushPendingConfirms(ctx context.Context, peer SessionPeer) error {
	var list []dn.PendingRestoreConfirm
	if err := m.Store.Read(ctx, func(r Repo) error {
		var err error
		list, err = r.PendingConfirmList()
		return err
	}); err != nil {
		return err
	}
	var firstTransport error
	for _, p := range list {
		err := m.deliverConfirm(ctx, p, peer)
		if err == nil {
			_ = m.deleteConfirm(ctx, p.JobID)
			continue
		}
		hubReject, temporary := classifyConfirmDeliverErr(err)
		if hubReject {
			if !temporary {
				_ = m.deleteConfirm(ctx, p.JobID)
			}
			continue
		}
		if firstTransport == nil {
			firstTransport = err
		}
	}
	return firstTransport
}
