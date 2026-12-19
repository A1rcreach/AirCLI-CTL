package node

import (
	"crypto/ed25519"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func (m *Module) join(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeJoinParams)
	if err := dn.ValidateName(p.Name); err != nil {
		return nil, fault.New(fault.Invalid, "invalid node name")
	}
	if err := dn.ValidateLabels(p.Labels); err != nil {
		return nil, fault.New(fault.Invalid, "invalid labels")
	}
	if strings.TrimSpace(p.Token) == "" || strings.TrimSpace(p.PublicKey) == "" {
		return nil, fault.New(fault.Invalid, "token and public_key required")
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
			return fault.New(fault.Denied, "invalid join token")
		}
		if err := dn.TokenUsable(tok, now); err != nil {
			return fault.New(fault.Denied, "%s", err.Error())
		}
		if _, exists, err := r.NodeByName(p.Name); err != nil {
			return err
		} else if exists {
			return fault.New(fault.Conflict, "node name %s already exists", p.Name)
		}
		priv, caPEM, ok, err := m.platformKeyGet(r)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.Internal, "hub signing key missing")
		}
		nodeCert, certFP, err := issueNodeCert(m.rand(), ed25519.PrivateKey(priv), caPEM, nodeID, p.PublicKey, now)
		if err != nil {
			return fault.New(fault.Invalid, "public_key: %s", err.Error())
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

func (m *Module) leave(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeLeaveParams)
	var kicked string
	var spokeLeft bool
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		if p.ID == "" {
			st, err := m.hubGet(r)
			if err != nil {
				return err
			}
			if st.Mode == dn.HubOn {
				return fault.New(fault.Conflict, "local hub is enabled; disable hub before leaving")
			}
			if st.NodeID == "" {
				return fault.New(fault.NotFound, "node is not enrolled to a hub")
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
			return fault.New(fault.NotFound, "node %s not found", p.ID)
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
	}
	if spokeLeft {
		m.stopSpoke()
		m.notifyLocalTelemetryChange(c.Ctx)
	}
	return api.OpResult{}, nil
}

func (m *Module) list(c *module.Call) (any, error) {
	now := m.now()
	var out []api.NodeInfo
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		list, err := r.NodeList()
		if err != nil {
			return err
		}
		for _, n := range list {
			dn.MarkOffline(&n, now)
			out = append(out, toInfo(n, now))
		}
		return nil
	})
	return api.NodeListResult{Nodes: out}, err
}

func (m *Module) show(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeShowParams)
	now := m.now()
	var info api.NodeInfo
	var inv string
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		if p.ID == dn.LocalNodeID {
			var err error
			info, inv, err = m.showLocal(r, now)
			return err
		}
		n, ok, err := r.NodeGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "node %s not found", p.ID)
		}
		dn.MarkOffline(&n, now)
		info = toInfo(n, now)
		inv = n.InventoryJSON
		return nil
	})
	return api.NodeShowResult{Node: info, InventoryJSON: inv}, err
}

func (m *Module) rename(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeRenameParams)
	if err := dn.ValidateName(p.Name); err != nil {
		return nil, fault.New(fault.Invalid, "invalid node name")
	}
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "node %s not found", p.ID)
		}
		if other, exists, err := r.NodeByName(p.Name); err != nil {
			return err
		} else if exists && other.ID != p.ID {
			return fault.New(fault.Conflict, "node name %s already exists", p.Name)
		}
		n.Name = p.Name
		return r.NodePut(n)
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

func (m *Module) labelsSet(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeLabelsSetParams)
	if err := dn.ValidateLabels(p.Labels); err != nil {
		return nil, fault.New(fault.Invalid, "invalid labels")
	}
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "node %s not found", p.ID)
		}
		n.Labels = p.Labels
		return r.NodePut(n)
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

func (m *Module) revoke(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeRevokeParams)
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "node %s not found", p.ID)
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
	return api.OpResult{}, nil
}

func (m *Module) inventoryReport(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeInventoryReportParams)
	now := m.now()
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(p.NodeID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "node %s not found", p.NodeID)
		}
		if n.Status == dn.StatusRevoked {
			return fault.New(fault.Denied, "node revoked")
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
