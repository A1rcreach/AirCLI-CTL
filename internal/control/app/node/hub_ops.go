package node

import (
	"context"
	"crypto/ed25519"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
)

func (m *Module) hubGet(r Repo) (dn.HubState, error) {
	st, err := r.HubGet()
	if err != nil {
		return st, err
	}
	if m.Sealer != nil {
		if len(st.NodeKeySealed) > 0 {
			b, err := m.Sealer.Open(port.Binding{Table: "node_hub", Row: "1", Purpose: "node-key"}, st.NodeKeySealed)
			if err != nil {
				return st, err
			}
			st.NodeKeyPEM = string(b)
		}
		if len(st.HubServerKeySealed) > 0 {
			b, err := m.Sealer.Open(port.Binding{Table: "node_hub", Row: "1", Purpose: "hub-server-key"}, st.HubServerKeySealed)
			if err != nil {
				return st, err
			}
			st.HubServerKeyPEM = string(b)
		}
	} else {
		if len(st.NodeKeySealed) > 0 && st.NodeKeyPEM == "" {
			st.NodeKeyPEM = string(st.NodeKeySealed)
		}
		if len(st.HubServerKeySealed) > 0 && st.HubServerKeyPEM == "" {
			st.HubServerKeyPEM = string(st.HubServerKeySealed)
		}
	}
	return st, nil
}

func (m *Module) hubPut(r Repo, st dn.HubState) error {
	if m.Sealer != nil {
		if st.NodeKeyPEM != "" {
			sealed, err := m.Sealer.Seal(port.Binding{Table: "node_hub", Row: "1", Purpose: "node-key"}, []byte(st.NodeKeyPEM))
			if err != nil {
				return err
			}
			st.NodeKeySealed = sealed
		} else {
			st.NodeKeySealed = nil
		}
		if st.HubServerKeyPEM != "" {
			sealed, err := m.Sealer.Seal(port.Binding{Table: "node_hub", Row: "1", Purpose: "hub-server-key"}, []byte(st.HubServerKeyPEM))
			if err != nil {
				return err
			}
			st.HubServerKeySealed = sealed
		} else {
			st.HubServerKeySealed = nil
		}
		st.NodeKeyPEM = ""
		st.HubServerKeyPEM = ""
	} else {
		if st.NodeKeyPEM != "" {
			st.NodeKeySealed = []byte(st.NodeKeyPEM)
		}
		if st.HubServerKeyPEM != "" {
			st.HubServerKeySealed = []byte(st.HubServerKeyPEM)
		}
	}
	return r.HubPut(st)
}

func (m *Module) platformKeyGet(r Repo) (priv []byte, caPEM string, ok bool, err error) {
	priv, caPEM, ok, err = r.PlatformKeyGet()
	if err != nil || !ok || len(priv) == 0 {
		return priv, caPEM, ok, err
	}
	if m.Sealer != nil {
		plain, err := m.Sealer.Open(port.Binding{Table: "node_platform_keys", Row: "1", Purpose: "platform-key"}, priv)
		if err != nil {
			return nil, "", false, err
		}
		return plain, caPEM, true, nil
	}
	return priv, caPEM, true, nil
}

func (m *Module) platformKeyPut(r Repo, priv []byte, caPEM string) error {
	out := priv
	if m.Sealer != nil && len(priv) > 0 {
		sealed, err := m.Sealer.Seal(port.Binding{Table: "node_platform_keys", Row: "1", Purpose: "platform-key"}, priv)
		if err != nil {
			return err
		}
		out = sealed
	}
	return r.PlatformKeyPut(out, caPEM)
}

// HubMaterial returns the hub listener's TLS material with decrypted server key.
func (m *Module) HubMaterial(ctx context.Context) (caPEM, certPEM, keyPEM string, err error) {
	err = m.Store.Read(ctx, func(r Repo) error {
		st, err := m.hubGet(r)
		if err != nil {
			return err
		}
		if st.Mode != dn.HubOn || st.HubServerCertPEM == "" || st.HubServerKeyPEM == "" || st.CACertPEM == "" {
			return fault.User(fault.Invalid, "err.detail.node.hub_not_enabled", nil, "hub not enabled or server material missing")
		}
		caPEM, certPEM, keyPEM = st.CACertPEM, st.HubServerCertPEM, st.HubServerKeyPEM
		return nil
	})
	return caPEM, certPEM, keyPEM, err
}

func (m *Module) hubStatus(c module.TypedCall[api.Empty]) (any, error) {
	var st dn.HubState
	var caFP string
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		var err error
		st, err = m.hubGet(r)
		if err != nil {
			return err
		}
		_, ca, ok, err := m.platformKeyGet(r)
		if err != nil {
			return err
		}
		if ok {
			caFP = certFP(ca)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return api.NodeHubStatusResult{Mode: string(st.Mode), NodeID: st.NodeID, HubEndpoint: st.HubEndpoint, HeartbeatSec: st.HeartbeatSec, OfflineSec: st.OfflineSec, CAFingerprint: caFP}, nil
}

func (m *Module) hubEnable(c module.TypedCall[api.NodeHubEnableParams]) (any, error) {
	p := c.Params
	hb, off := p.HeartbeatSec, p.OfflineSec
	if hb <= 0 {
		hb = dn.DefaultHeartbeatSec
	}
	if off <= 0 {
		off = dn.DefaultOfflineSec
	}
	if off < hb*2 {
		return nil, fault.User(fault.Invalid, "err.detail.node.offline_sec_least_2x_heartbeat_sec", nil, "offline_sec must be at least 2x heartbeat_sec")
	}
	now := m.now()
	var fromTelemID, toTelemID string
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		st, err := m.hubGet(r)
		if err != nil {
			return err
		}
		if spokeEnrolled(st) {
			return fault.User(fault.Conflict, "err.detail.node.host_enrolled_remote_hub_leave_enabling", nil, "this host is enrolled to a remote hub; leave before enabling local hub")
		}
		if st.Mode == dn.HubOn {
			st.HeartbeatSec, st.OfflineSec, st.UpdatedAt = hb, off, now
			if p.Listen != "" {
				st.Listen = p.Listen
				st.HubEndpoint = p.Listen
			}
			if err := m.ensureLocalHubNode(r, &st, now); err != nil {
				return err
			}
			fromTelemID, toTelemID = st.NodeID, st.NodeID
			return m.hubPut(r, st)
		}
		// Disabling the hub stops serving; it does not retire the platform.
		// Reuse the stored platform CA and signing key so nodes that joined
		// before keep their certificates and the recorded CA fingerprint.
		priv, caPEM, haveKey, err := m.platformKeyGet(r)
		if err != nil {
			return err
		}
		if !haveKey {
			_, priv, err = platsign.Generate(m.rand())
			if err != nil {
				return err
			}
			caPEM, err = m.selfSignedCA(ed25519.PrivateKey(priv), now)
			if err != nil {
				return err
			}
			if err := m.platformKeyPut(r, priv, caPEM); err != nil {
				return err
			}
		}
		srvCert, srvKey := st.HubServerCertPEM, st.HubServerKeyPEM
		if srvCert == "" || srvKey == "" {
			srvCert, srvKey, err = issueHubServerCert(m.rand(), ed25519.PrivateKey(priv), caPEM, now)
			if err != nil {
				return err
			}
		}
		listen := p.Listen
		endpoint := listen
		// Preserve local host metadata (custom name, user labels, joined_at) across hub enable.
		st = dn.HubState{
			Mode: dn.HubOn, CACertPEM: caPEM, HeartbeatSec: hb, OfflineSec: off, UpdatedAt: now,
			Listen: listen, HubEndpoint: endpoint, HubServerCertPEM: srvCert, HubServerKeyPEM: srvKey,
			LocalName: st.LocalName, LocalLabels: st.LocalLabels, LocalJoinedAt: st.LocalJoinedAt,
		}
		if err := m.ensureLocalHubNode(r, &st, now); err != nil {
			return err
		}
		fromTelemID, toTelemID = dn.LocalNodeID, st.NodeID
		return m.hubPut(r, st)
	})
	if err != nil {
		return nil, err
	}
	m.Registry().KickAll()
	m.notifyLocalTelemetryChange(c.Ctx, fromTelemID, toTelemID)
	return m.hubStatus(module.TypedCall[api.Empty]{Call: c.Call, Params: &api.Empty{}})
}

func (m *Module) hubDisable(c module.TypedCall[api.Empty]) (any, error) {
	now := m.now()
	var prevNodeID string
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		st, err := m.hubGet(r)
		if err != nil {
			return err
		}
		if st.NodeID != "" {
			prevNodeID = st.NodeID
			if n, ok, err := r.NodeGet(st.NodeID); err == nil && ok {
				st.LocalLabels = extractUserLabels(n.Labels)
				if st.LocalJoinedAt == 0 && n.JoinedAt > 0 {
					st.LocalJoinedAt = n.JoinedAt
				}
				if st.LocalName == "" && n.Name != "" && n.Name != defaultLocalHostname() {
					st.LocalName = n.Name
				}
			}
			_ = r.DesiredDelete(st.NodeID)
			if err := r.NodeDelete(st.NodeID); err != nil {
				return err
			}
		}
		st.Mode = dn.HubOff
		st.NodeID = ""
		st.NodeCertPEM = ""
		st.NodeKeyPEM = ""
		st.HubServerCertPEM = ""
		st.HubServerKeyPEM = ""
		st.Listen = ""
		st.HubEndpoint = ""
		st.UpdatedAt = now
		return m.hubPut(r, st)
	})
	if err != nil {
		return nil, err
	}
	m.Registry().KickAll()
	m.notifyLocalTelemetryChange(c.Ctx, prevNodeID, dn.LocalNodeID)
	return m.hubStatus(c)
}

func (m *Module) requireHub(r Repo) (dn.HubState, error) {
	st, err := m.hubGet(r)
	if err != nil {
		return st, err
	}
	if st.Mode != dn.HubOn {
		return st, fault.User(fault.Conflict, "err.detail.node.hub_is_not_enabled", nil, "hub is not enabled")
	}
	return st, nil
}
