package node

import (
	"crypto/ed25519"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func (m *Module) join(c module.TypedCall[api.NodeJoinParams]) (any, error) {
	p := c.Params
	if err := dn.ValidateName(p.Name); err != nil {
		return nil, fault.User(fault.Invalid, "err.detail.node.invalid_node_name", nil, "invalid node name")
	}
	if err := dn.ValidateLabels(p.Labels); err != nil {
		return nil, fault.User(fault.Invalid, "err.detail.node.invalid_labels", nil, "invalid labels")
	}
	if strings.TrimSpace(p.Token) == "" || strings.TrimSpace(p.PublicKey) == "" {
		return nil, fault.User(fault.Invalid, "err.detail.node.token_and_public_key_required", nil, "token and public_key required")
	}
	now := m.now()
	nodeID := m.Env.IDs.New()
	var result api.NodeJoinResult
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		st, err := m.requireHub(r)
		if err != nil {
			return err
		}
		tok, ok, err := r.TokenByHash(dn.HashToken(p.Token))
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.Denied, "err.detail.node.invalid_join_token", nil, "invalid join token")
		}
		if err := dn.TokenUsable(tok, now); err != nil {
			return err
		}
		if _, exists, err := r.NodeByName(p.Name); err != nil {
			return err
		} else if exists {
			return fault.User(fault.Conflict, "err.detail.node.exists", map[string]string{"kind": "node", "name": fmt.Sprint(p.Name)}, "node name %s already exists", p.Name)
		}
		priv, caPEM, ok, err := m.platformKeyGet(r)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.Internal, "err.detail.node.hub_signing_key_missing", nil, "hub signing key missing")
		}
		nodeCert, certFP, err := issueNodeCert(m.rand(), ed25519.PrivateKey(priv), caPEM, nodeID, p.PublicKey, now)
		if err != nil {
			return fault.User(fault.Invalid, "err.detail.node.public_key", nil, "public_key: %s", err.Error())
		}
		n := dn.Node{
			ID: nodeID, Name: p.Name, Labels: p.Labels, Status: dn.StatusJoining,
			CertFP: certFP, PublicKey: p.PublicKey, JoinedAt: now,
			Capabilities: []string{},
		}
		if err := r.NodePut(n); err != nil {
			return err
		}
		if tok.UsesLeft > 0 {
			tok.UsesLeft--
		}
		if err := r.TokenPut(tok); err != nil {
			return err
		}
		result = api.NodeJoinResult{NodeID: nodeID, CACertPEM: caPEM, NodeCertPEM: nodeCert, HubEndpoint: st.HubEndpoint, HeartbeatSec: st.HeartbeatSec, OfflineSec: st.OfflineSec}
		return nil
	})
	return result, err
}

func (m *Module) leave(c module.TypedCall[api.NodeLeaveParams]) (any, error) {
	p := c.Params
	var kicked string
	var spokeLeft bool
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		if p.ID == "" {
			st, err := m.hubGet(r)
			if err != nil {
				return err
			}
			if st.Mode == dn.HubOn {
				return fault.User(fault.Conflict, "err.detail.node.local_hub_enabled_disable_hub_leaving", nil, "local hub is enabled; disable hub before leaving")
			}
			if st.NodeID == "" {
				return fault.User(fault.NotFound, "err.detail.node.node_enrolled_hub", nil, "node is not enrolled to a hub")
			}
			st.NodeID = ""
			st.HubEndpoint = ""
			st.CACertPEM = ""
			st.NodeCertPEM = ""
			st.NodeKeyPEM = ""
			spokeLeft = true
			return m.hubPut(r, st)
		}
		if _, ok, err := r.NodeGet(p.ID); err != nil {
			return err
		} else if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": fmt.Sprint(p.ID)}, "node %s not found", p.ID)
		}
		kicked = p.ID
		if err := r.DesiredDelete(p.ID); err != nil {
			return err
		}
		return r.NodeDelete(p.ID)
	})
	if err != nil {
		return nil, err
	}
	if kicked != "" {
		m.Registry().Kick(kicked)
		if m.NotifyForward != nil {
			_ = m.NotifyForward.OnNodeRevoked(c.Ctx, kicked)
		}
	}
	if spokeLeft {
		m.stopSpoke()
		if m.NotifyForward != nil {
			_ = m.NotifyForward.OnSpokeLeave(c.Ctx)
		}
		m.notifyLocalTelemetryChange(c.Ctx, "", dn.LocalNodeID)
	}
	return api.OpResult{}, nil
}

func (m *Module) list(c module.TypedCall[api.Empty]) (any, error) {
	now := m.now()
	var st dn.HubState
	var rows []dn.Node
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		st, err = m.hubGet(r)
		if err != nil {
			return err
		}
		rows, err = r.NodeList()
		return err
	}); err != nil {
		return api.NodeListResult{}, err
	}
	out := make([]api.NodeInfo, 0, len(rows)+1)
	if st.Mode != dn.HubOn {
		localInfo, _ := m.localNodeView(c.Ctx, st, now)
		out = append(out, localInfo)
	}
	for _, n := range rows {
		dn.MarkOffline(&n, now)
		out = append(out, toInfo(n, now))
	}
	return api.NodeListResult{Nodes: out}, nil
}

func (m *Module) show(c module.TypedCall[api.NodeShowParams]) (any, error) {
	p := c.Params
	now := m.now()
	var st dn.HubState
	var found bool
	var n dn.Node
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		if p.ID == dn.LocalNodeID {
			var err error
			st, err = m.hubGet(r)
			if err != nil {
				return err
			}
			if st.Mode == dn.HubOn && st.NodeID != "" {
				n, found, err = r.NodeGet(st.NodeID)
				return err
			}
			return nil
		}
		var err error
		n, found, err = r.NodeGet(p.ID)
		if err != nil {
			return err
		}
		if !found {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": fmt.Sprint(p.ID)}, "node %s not found", p.ID)
		}
		return nil
	}); err != nil {
		return api.NodeShowResult{}, err
	}
	if p.ID == dn.LocalNodeID && !found {
		info, inv := m.localNodeView(c.Ctx, st, now)
		return api.NodeShowResult{Node: info, InventoryJSON: inv}, nil
	}
	dn.MarkOffline(&n, now)
	return api.NodeShowResult{Node: toInfo(n, now), InventoryJSON: n.InventoryJSON}, nil
}

func (m *Module) rename(c module.TypedCall[api.NodeRenameParams]) (any, error) {
	p := c.Params
	name := strings.TrimSpace(p.Name)
	if err := dn.ValidateName(name); err != nil {
		return nil, fault.User(fault.Invalid, "err.detail.node.invalid_node_name", nil, "invalid node name")
	}
	now := m.now()
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		st, err := m.hubGet(r)
		if err != nil {
			return err
		}
		if p.ID == dn.LocalNodeID && st.Mode != dn.HubOn {
			st.LocalName = name
			st.UpdatedAt = now
			if st.LocalJoinedAt == 0 {
				st.LocalJoinedAt = m.localJoinedAt(st, now)
			}
			return m.hubPut(r, st)
		}
		targetID := p.ID
		if p.ID == dn.LocalNodeID && st.Mode == dn.HubOn && st.NodeID != "" {
			targetID = st.NodeID
		}
		n, ok, err := r.NodeGet(targetID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": fmt.Sprint(p.ID)}, "node %s not found", p.ID)
		}
		if other, exists, err := r.NodeByName(name); err != nil {
			return err
		} else if exists && other.ID != targetID {
			return fault.User(fault.Conflict, "err.detail.node.exists", map[string]string{"kind": "node", "name": fmt.Sprint(name)}, "node name %s already exists", name)
		}
		n.Name = name
		if err := r.NodePut(n); err != nil {
			return err
		}
		if st.Mode == dn.HubOn && targetID == st.NodeID {
			st.LocalName = name
			st.UpdatedAt = now
			return m.hubPut(r, st)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

func (m *Module) labelsSet(c module.TypedCall[api.NodeLabelsSetParams]) (any, error) {
	p := c.Params
	if err := dn.ValidateLabels(p.Labels); err != nil {
		return nil, fault.User(fault.Invalid, "err.detail.node.invalid_labels", nil, "invalid labels")
	}
	now := m.now()
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		st, err := m.hubGet(r)
		if err != nil {
			return err
		}
		if p.ID == dn.LocalNodeID && st.Mode != dn.HubOn {
			st.LocalLabels = extractUserLabels(p.Labels)
			st.UpdatedAt = now
			if st.LocalJoinedAt == 0 {
				st.LocalJoinedAt = m.localJoinedAt(st, now)
			}
			return m.hubPut(r, st)
		}
		targetID := p.ID
		if p.ID == dn.LocalNodeID && st.Mode == dn.HubOn && st.NodeID != "" {
			targetID = st.NodeID
		}
		n, ok, err := r.NodeGet(targetID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": fmt.Sprint(p.ID)}, "node %s not found", p.ID)
		}
		if st.Mode == dn.HubOn && targetID == st.NodeID {
			userLabels := extractUserLabels(p.Labels)
			n.Labels = mergeLocalLabels(userLabels, "hub")
			if err := r.NodePut(n); err != nil {
				return err
			}
			st.LocalLabels = userLabels
			st.UpdatedAt = now
			return m.hubPut(r, st)
		}
		n.Labels = p.Labels
		return r.NodePut(n)
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

func (m *Module) revoke(c module.TypedCall[api.NodeRevokeParams]) (any, error) {
	p := c.Params
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": fmt.Sprint(p.ID)}, "node %s not found", p.ID)
		}
		n.Status = dn.StatusRevoked
		if err := r.DesiredDelete(p.ID); err != nil {
			return err
		}
		return r.NodePut(n)
	})
	if err != nil {
		return nil, err
	}
	m.Registry().Kick(p.ID)
	if m.NotifyForward != nil {
		_ = m.NotifyForward.OnNodeRevoked(c.Ctx, p.ID)
	}
	return api.OpResult{}, nil
}

func (m *Module) inventoryReport(c module.TypedCall[api.NodeInventoryReportParams]) (any, error) {
	p := c.Params
	now := m.now()
	err := m.Store.Write(c.Ctx, func(r Repo) error {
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
		n.InventoryJSON = p.InventoryJSON
		n.InventoryAsOf = now
		return r.NodePut(n)
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

const defaultDesiredTTL = 3600
