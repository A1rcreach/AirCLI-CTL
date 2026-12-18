package node

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

// Repo is the module's persistence view.
type Repo = port.NodeRepo

// Module is the multi-node hub/spoke use-case module.
type Module struct {
	Env        module.Env
	Store      port.UnitOfWork[Repo]
	Portable   Portable
	Plans      PlanApplier
	Archives   ArchiveStore
	EnrollDial EnrollDialer
	// OutboundDial opens a hub session for spoke-side confirm reports.
	OutboundDial DialFunc
	// Inventory builds the non-authoritative directory snapshot pushed each heartbeat.
	Inventory InventorySource
	// Sealer seals node/platform private keys at rest under the control master key.
	Sealer port.Sealer
	// Tunnels tracks active multiplexed tunnels to Spokes (lazy-initialized if nil).
	Tunnels *TunnelRegistry
	// LocalOp executes OpRPC requests targeting this node in-process.
	LocalOp LocalOpFunc
	// SessionStream handles inbound interactive StreamSession (0x04) connections.
	SessionStream func(ctx context.Context, st net.Conn)
	// Telemetry receives real-time telemetry frames pushed on StreamTelemetry (0x02).
	Telemetry TelemetrySink
	// SampleTelemetry collects one local host telemetry JSON payload for Spoke->Hub push.
	SampleTelemetry func(ctx context.Context) ([]byte, error)
	// SSOKeys returns the Hub's public ticket-verification keys for Spoke sync.
	SSOKeys func(ctx context.Context) ([]port.SSOVerifyKey, error)
	// SyncSSOKeys stores Hub ticket-verification keys locally on a Spoke.
	SyncSSOKeys func(ctx context.Context, keys []port.SSOVerifyKey) error

	tunnelInit sync.Once
	spokeMu    sync.Mutex
	spokeStop  func()
}

func (m *Module) setSpokeStop(fn func()) {
	m.spokeMu.Lock()
	m.spokeStop = fn
	m.spokeMu.Unlock()
}

func (m *Module) stopSpoke() {
	m.spokeMu.Lock()
	fn := m.spokeStop
	m.spokeMu.Unlock()
	if fn != nil {
		fn()
	}
}

// Registry returns the module's TunnelRegistry (initializing lazily if needed).
func (m *Module) Registry() *TunnelRegistry {
	m.tunnelInit.Do(func() {
		if m.Tunnels == nil {
			m.Tunnels = NewTunnelRegistry()
		}
	})
	return m.Tunnels
}

// Router returns a NodeRouter configured for this Module.
func (m *Module) Router() *NodeRouter {
	return &NodeRouter{
		LocalNodeID: func() string {
			var id string
			_ = m.Store.Read(context.Background(), func(r Repo) error {
				if h, err := r.HubGet(); err == nil {
					id = h.NodeID
				}
				return nil
			})
			return id
		},
		Tunnels: m.Registry(),
		Local:   m.LocalOp,
	}
}

// Name is the module name.
func (m *Module) Name() string { return "node" }

// Ops is the operation table.
func (m *Module) Ops() []module.OpDef {
	nodeID := module.Named(policy.Node, func(p *api.NodeShowParams) string { return p.ID })
	renameID := module.Named(policy.Node, func(p *api.NodeRenameParams) string { return p.ID })
	labelsID := module.Named(policy.Node, func(p *api.NodeLabelsSetParams) string { return p.ID })
	revokeID := module.Named(policy.Node, func(p *api.NodeRevokeParams) string { return p.ID })
	tokenID := module.Named(policy.Node, func(p *api.NodeTokenRevokeParams) string { return p.ID })
	hbID := module.Named(policy.Node, func(p *api.NodeHeartbeatParams) string { return p.NodeID })
	invID := module.Named(policy.Node, func(p *api.NodeInventoryReportParams) string { return p.NodeID })
	desNode := module.Named(policy.Node, func(p *api.NodeDesiredSubmitParams) string { return p.NodeID })
	desGet := module.Named(policy.Node, func(p *api.NodeDesiredGetParams) string { return p.NodeID })
	desAck := module.Named(policy.Node, func(p *api.NodeDesiredAckParams) string { return p.NodeID })
	syncID := module.Named(policy.Node, func(p *api.NodeSyncShowParams) string { return p.ID })
	syncCancel := module.Named(policy.Node, func(p *api.NodeSyncCancelParams) string { return p.ID })
	resID := module.Named(policy.Node, func(p *api.NodeRestoreShowParams) string { return p.ID })
	resCancel := module.Named(policy.Node, func(p *api.NodeRestoreCancelParams) string { return p.ID })
	kind := module.Kind(policy.Node)
	return []module.OpDef{
		{Op: api.OpNodeHubStatus, Class: policy.AdminOnly, Effect: module.Read, Resource: kind, Handler: m.hubStatus},
		{Op: api.OpNodeHubEnable, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.hubEnable},
		{Op: api.OpNodeHubDisable, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.hubDisable},
		{Op: api.OpNodeTokenCreate, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.tokenCreate},
		{Op: api.OpNodeTokenList, Class: policy.AdminOnly, Effect: module.Read, Resource: kind, Handler: m.tokenList},
		{Op: api.OpNodeTokenRevoke, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: tokenID, Handler: m.tokenRevoke},
		{Op: api.OpNodeJoin, Class: policy.Internal, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.join},
		{Op: api.OpNodeLeave, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.leave},
		{Op: api.OpNodeList, Class: policy.AdminOnly, Effect: module.Read, Resource: kind, Handler: m.list},
		{Op: api.OpNodeShow, Class: policy.AdminOnly, Effect: module.Read, Resource: nodeID, Handler: m.show},
		{Op: api.OpNodeRename, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: renameID, Handler: m.rename},
		{Op: api.OpNodeLabelsSet, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: labelsID, Handler: m.labelsSet},
		{Op: api.OpNodeRevoke, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: revokeID, Handler: m.revoke},
		{Op: api.OpNodeHeartbeat, Class: policy.Internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: hbID, Handler: m.heartbeat},
		{Op: api.OpNodeInventoryReport, Class: policy.Internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: invID, Handler: m.inventoryReport},
		{Op: api.OpNodeDesiredSubmit, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: desNode, Handler: m.desiredSubmit},
		{Op: api.OpNodeDesiredGet, Class: policy.Internal, Effect: module.Read, Resource: desGet, Handler: m.desiredGet},
		{Op: api.OpNodeDesiredAck, Class: policy.Internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: desAck, Handler: m.desiredAck},
		{Op: api.OpNodeSyncCreate, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.syncCreate},
		{Op: api.OpNodeSyncShow, Class: policy.AdminOnly, Effect: module.Read, Resource: syncID, Handler: m.syncShow},
		{Op: api.OpNodeSyncList, Class: policy.AdminOnly, Effect: module.Read, Resource: kind, Handler: m.syncList},
		{Op: api.OpNodeSyncCancel, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: syncCancel, Handler: m.syncCancel},
		{Op: api.OpNodeRestoreCreate, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.restoreCreate},
		{Op: api.OpNodeRestoreShow, Class: policy.AdminOnly, Effect: module.Read, Resource: resID, Handler: m.restoreShow},
		{Op: api.OpNodeRestoreList, Class: policy.AdminOnly, Effect: module.Read, Resource: kind, Handler: m.restoreList},
		{Op: api.OpNodeRestoreCancel, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: resCancel, Handler: m.restoreCancel},
		{Op: api.OpNodeWorkReport, Class: policy.Internal, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: kind, Handler: m.workReport},
		{Op: api.OpNodeEnroll, Class: policy.AdminOnly, Effect: module.Write, Confirm: api.ConfirmCritical, Resource: kind, Handler: m.enroll},
	}
}

type idReader struct {
	ids interface{ Secret(int) []byte }
}

func (r idReader) Read(p []byte) (int, error) {
	b := r.ids.Secret(len(p))
	copy(p, b)
	return len(p), nil
}

func (m *Module) rand() idReader { return idReader{ids: m.Env.IDs} }

func (m *Module) now() int64 { return m.Env.Clock.Now().Unix() }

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
			return fmt.Errorf("hub not enabled or server material missing")
		}
		caPEM, certPEM, keyPEM = st.CACertPEM, st.HubServerCertPEM, st.HubServerKeyPEM
		return nil
	})
	return caPEM, certPEM, keyPEM, err
}

func (m *Module) hubStatus(c *module.Call) (any, error) {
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

func (m *Module) hubEnable(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeHubEnableParams)
	hb, off := p.HeartbeatSec, p.OfflineSec
	if hb <= 0 {
		hb = dn.DefaultHeartbeatSec
	}
	if off <= 0 {
		off = dn.DefaultOfflineSec
	}
	if off < hb*2 {
		return nil, fault.New(fault.Invalid, "offline_sec must be at least 2x heartbeat_sec")
	}
	now := m.now()
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		st, err := m.hubGet(r)
		if err != nil {
			return err
		}
		if spokeEnrolled(st) {
			return fault.New(fault.Conflict, "this host is enrolled to a remote hub; leave before enabling local hub")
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
		// The local directory node gets a fresh node_id on every enable.
		st = dn.HubState{Mode: dn.HubOn, CACertPEM: caPEM, HeartbeatSec: hb, OfflineSec: off, UpdatedAt: now, Listen: listen, HubEndpoint: endpoint, HubServerCertPEM: srvCert, HubServerKeyPEM: srvKey}
		if err := m.ensureLocalHubNode(r, &st, now); err != nil {
			return err
		}
		return m.hubPut(r, st)
	})
	if err != nil {
		return nil, err
	}
	m.Registry().KickAll()
	return m.hubStatus(c)
}

func (m *Module) hubDisable(c *module.Call) (any, error) {
	now := m.now()
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		st, err := m.hubGet(r)
		if err != nil {
			return err
		}
		if st.NodeID != "" {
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
	return m.hubStatus(c)
}

func (m *Module) requireHub(r Repo) (dn.HubState, error) {
	st, err := m.hubGet(r)
	if err != nil {
		return st, err
	}
	if st.Mode != dn.HubOn {
		return st, fault.New(fault.Conflict, "hub is not enabled")
	}
	return st, nil
}

func (m *Module) tokenCreate(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeTokenCreateParams)
	kind := dn.TokenKind(p.Kind)
	if kind != dn.TokenOnce && kind != dn.TokenReusable {
		return nil, fault.New(fault.Invalid, "kind must be once or reusable")
	}
	uses := p.Uses
	if kind == dn.TokenOnce {
		uses = 1
	} else if uses == 0 {
		uses = -1
	} else if uses < 0 {
		return nil, fault.New(fault.Invalid, "uses must be >= 0")
	}
	secret := m.Env.IDs.Token()
	id := m.Env.IDs.New()
	now := m.now()
	var exp int64
	if p.ExpiresIn > 0 {
		exp = now + int64(p.ExpiresIn)
	}
	tok := dn.JoinToken{ID: id, Kind: kind, Label: p.Label, Hash: dn.HashToken(secret), ExpiresAt: exp, UsesLeft: uses, CreatedBy: c.Caller.User, CreatedAt: now}
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		if _, err := m.requireHub(r); err != nil {
			return err
		}
		return r.TokenPut(tok)
	})
	if err != nil {
		return nil, err
	}
	return api.NodeTokenCreateResult{ID: id, Token: secret, Kind: string(kind), Label: p.Label, ExpiresAt: exp, UsesLeft: uses}, nil
}

func (m *Module) tokenList(c *module.Call) (any, error) {
	var out []api.NodeTokenInfo
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		list, err := r.TokenList()
		if err != nil {
			return err
		}
		for _, t := range list {
			out = append(out, api.NodeTokenInfo{ID: t.ID, Kind: string(t.Kind), Label: t.Label, ExpiresAt: t.ExpiresAt, UsesLeft: t.UsesLeft, CreatedBy: t.CreatedBy, CreatedAt: t.CreatedAt, RevokedAt: t.RevokedAt})
		}
		return nil
	})
	return api.NodeTokenListResult{Tokens: out}, err
}

func (m *Module) tokenRevoke(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeTokenRevokeParams)
	now := m.now()
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		tok, ok, err := r.TokenGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "token %s not found", p.ID)
		}
		if tok.RevokedAt > 0 {
			return nil
		}
		tok.RevokedAt = now
		return r.TokenPut(tok)
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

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

func (m *Module) desiredSubmit(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeDesiredSubmitParams)
	if strings.TrimSpace(p.IntentsJSON) == "" {
		return nil, fault.New(fault.Invalid, "intents_json required")
	}
	if !json.Valid([]byte(p.IntentsJSON)) {
		return nil, fault.New(fault.Invalid, "intents_json must be JSON")
	}
	ttl := p.TTLSec
	if ttl <= 0 {
		ttl = defaultDesiredTTL
	}
	now := m.now()
	var env api.NodeDesiredEnvelope
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		if _, err := m.requireHub(r); err != nil {
			return err
		}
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
		gen := n.PendingGen + 1
		if gen <= n.AppliedGen {
			gen = n.AppliedGen + 1
		}
		priv, _, okKey, err := m.platformKeyGet(r)
		if err != nil {
			return err
		}
		if !okKey {
			return fault.New(fault.Internal, "hub signing key missing")
		}
		de := dn.DesiredEnvelope{NodeID: p.NodeID, Generation: gen, IssuedAt: now, ExpiresAt: now + int64(ttl), IntentsJSON: p.IntentsJSON}
		sig, err := platsign.Sign(ed25519.PrivateKey(priv), dn.CanonicalUnsigned(de))
		if err != nil {
			return err
		}
		de.Signature = sig
		if err := r.DesiredPut(de); err != nil {
			return err
		}
		n.PendingGen = gen
		if err := r.NodePut(n); err != nil {
			return err
		}
		env = api.NodeDesiredEnvelope{NodeID: de.NodeID, Generation: de.Generation, IssuedAt: de.IssuedAt, ExpiresAt: de.ExpiresAt, IntentsJSON: de.IntentsJSON, Signature: de.Signature}
		return nil
	})
	return api.NodeDesiredSubmitResult{Envelope: env}, err
}

func (m *Module) desiredGet(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeDesiredGetParams)
	now := m.now()
	var present bool
	var env api.NodeDesiredEnvelope
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(p.NodeID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "node %s not found", p.NodeID)
		}
		e, ok, err := r.DesiredGet(p.NodeID)
		if err != nil {
			return err
		}
		if !ok || e.Generation <= n.AppliedGen {
			return nil
		}
		if err := dn.EnvelopeFresh(e, now); err != nil {
			return nil
		}
		present = true
		env = api.NodeDesiredEnvelope{NodeID: e.NodeID, Generation: e.Generation, IssuedAt: e.IssuedAt, ExpiresAt: e.ExpiresAt, IntentsJSON: e.IntentsJSON, Signature: e.Signature}
		return nil
	})
	return api.NodeDesiredGetResult{Present: present, Envelope: env}, err
}

func (m *Module) desiredAck(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeDesiredAckParams)
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(p.NodeID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "node %s not found", p.NodeID)
		}
		if err := dn.NextGeneration(n.AppliedGen, p.Generation); err != nil && !(p.Generation == n.AppliedGen && !p.OK) {
			// allow ack of current pending even if equal only on failure retry? require strict increase on success
			if p.OK {
				return fault.New(fault.Conflict, "%s", err.Error())
			}
		}
		if p.OK {
			if err := dn.NextGeneration(n.AppliedGen, p.Generation); err != nil {
				return fault.New(fault.Conflict, "%s", err.Error())
			}
			n.AppliedGen = p.Generation
			if n.PendingGen == p.Generation {
				_ = r.DesiredDelete(p.NodeID)
			}
		}
		return r.NodePut(n)
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

func (m *Module) syncCreate(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeSyncCreateParams)
	conflict := dn.ConflictPolicy(p.Conflict)
	if conflict == "" {
		conflict = dn.ConflictReject
	}
	if conflict != dn.ConflictReject && conflict != dn.ConflictSourceWins {
		return nil, fault.New(fault.Invalid, "conflict must be reject or source_wins")
	}
	if len(p.Targets) == 0 || len(p.Objects) == 0 {
		return nil, fault.New(fault.Invalid, "targets and objects required")
	}
	objs := make([]dn.SyncObjectRef, 0, len(p.Objects))
	for _, o := range p.Objects {
		if !dn.ValidPortable(o.Kind) || o.Name == "" {
			return nil, fault.New(fault.Invalid, "invalid portable object %s/%s", o.Kind, o.Name)
		}
		objs = append(objs, dn.SyncObjectRef{Kind: o.Kind, Name: o.Name})
	}
	now := m.now()
	id := m.Env.IDs.New()
	job := dn.SyncJob{ID: id, SourceNodeID: p.SourceNodeID, Targets: append([]string(nil), p.Targets...), Objects: objs, Conflict: conflict, Phase: dn.PhasePending, CreatedBy: c.Caller.User, CreatedAt: now, UpdatedAt: now}
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		st, err := m.requireHub(r)
		if err != nil {
			return err
		}
		src := p.SourceNodeID
		if src == "" {
			src = st.NodeID
		}
		if src == "" {
			return fault.New(fault.Invalid, "source node required")
		}
		job.SourceNodeID = src
		for _, nid := range append([]string{src}, p.Targets...) {
			n, ok, err := r.NodeGet(nid)
			if err != nil {
				return err
			}
			if !ok || n.Status == dn.StatusRevoked {
				return fault.New(fault.NotFound, "node %s not found", nid)
			}
		}
		// Two-phase: mark preparing then prepared with payload digest of object list.
		job.Phase = dn.PhasePreparing
		job.UpdatedAt = m.now()
		if err := r.SyncPut(job); err != nil {
			return err
		}
		job.TargetResults = dn.InitTargetResults(job.Targets, m.now())
		job.Phase = dn.PhasePrepared
		job.UpdatedAt = m.now()
		// Stay at prepared until targets report real apply via session work.
		return r.SyncPut(job)
	})
	if err != nil {
		return nil, err
	}
	return api.NodeSyncCreateResult{Job: toSyncJob(job)}, nil
}

func (m *Module) syncShow(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeSyncShowParams)
	var job api.NodeSyncJob
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		j, ok, err := r.SyncGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "sync job %s not found", p.ID)
		}
		job = toSyncJob(j)
		return nil
	})
	return job, err
}

func (m *Module) syncList(c *module.Call) (any, error) {
	var out []api.NodeSyncJob
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		list, err := r.SyncList()
		if err != nil {
			return err
		}
		for _, j := range list {
			out = append(out, toSyncJob(j))
		}
		return nil
	})
	return api.NodeSyncListResult{Jobs: out}, err
}

func (m *Module) syncCancel(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeSyncCancelParams)
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		j, ok, err := r.SyncGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "sync job %s not found", p.ID)
		}
		switch j.Phase {
		case dn.PhaseSucceeded, dn.PhaseFailed, dn.PhaseCancelled:
			return fault.New(fault.Conflict, "job already %s", j.Phase)
		}
		j.Phase = dn.PhaseCancelled
		j.UpdatedAt = m.now()
		return r.SyncPut(j)
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

func (m *Module) restoreCreate(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeRestoreCreateParams)
	if p.SourceNodeID == "" || p.TargetNodeID == "" || p.ServiceName == "" || p.Archive == "" || p.ContentSHA256 == "" {
		return nil, fault.New(fault.Invalid, "source, target, service_name, archive and content_sha256 required")
	}
	if p.SourceNodeID == p.TargetNodeID {
		return nil, fault.New(fault.Invalid, "source and target must differ")
	}
	remaps := make([]dn.RestoreRemap, 0, len(p.Remaps))
	for _, r := range p.Remaps {
		remaps = append(remaps, dn.RestoreRemap{RunAsUser: r.RunAsUser, RunAsGroup: r.RunAsGroup, PathFrom: r.PathFrom, PathTo: r.PathTo, PortFrom: r.PortFrom, PortTo: r.PortTo})
	}
	if err := dn.RequireRestoreRemaps(remaps); err != nil {
		return nil, fault.New(fault.Invalid, "%s", err.Error())
	}
	now := m.now()
	id := m.Env.IDs.New()
	job := dn.RestoreJob{ID: id, SourceNodeID: p.SourceNodeID, TargetNodeID: p.TargetNodeID, ServiceName: p.ServiceName, Archive: p.Archive, ContentSHA256: p.ContentSHA256, Remaps: remaps, Phase: dn.PhasePending, CreatedBy: c.Caller.User, CreatedAt: now, UpdatedAt: now}
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		if _, err := m.requireHub(r); err != nil {
			return err
		}
		for _, nid := range []string{p.SourceNodeID, p.TargetNodeID} {
			n, ok, err := r.NodeGet(nid)
			if err != nil {
				return err
			}
			if !ok || n.Status == dn.StatusRevoked {
				return fault.New(fault.NotFound, "node %s not found", nid)
			}
		}
		job.Phase = dn.PhasePreparing
		job.UpdatedAt = m.now()
		if err := r.RestorePut(job); err != nil {
			return err
		}
		// Prepare validates hash format; commit marks orchestration ready.
		if _, err := hex.DecodeString(p.ContentSHA256); err != nil || len(p.ContentSHA256) != 64 {
			job.Phase = dn.PhaseFailed
			job.Error = "content_sha256 must be sha256 hex"
			job.UpdatedAt = m.now()
			_ = r.RestorePut(job)
			return fault.New(fault.Invalid, "%s", job.Error)
		}
		if err := dn.RequireRestoreRemaps(remaps); err != nil {
			job.Phase = dn.PhaseFailed
			job.Error = err.Error()
			job.UpdatedAt = m.now()
			_ = r.RestorePut(job)
			return fault.New(fault.Invalid, "%s", job.Error)
		}
		job.TargetResults = dn.InitTargetResults([]string{job.TargetNodeID}, m.now())
		job.Phase = dn.PhasePrepared
		job.UpdatedAt = m.now()
		// Stay prepared until target reports real stage/apply via session.
		return r.RestorePut(job)
	})
	if err != nil {
		return nil, err
	}
	// If both source and target tunnels are currently connected, start streaming
	// the archive immediately over StreamBlob (0x05) in the background.
	if _, okSrc := m.Registry().Get(job.SourceNodeID); okSrc {
		if _, okDst := m.Registry().Get(job.TargetNodeID); okDst {
			go func() {
				_ = m.RelayRestore(context.Background(), job.ID)
			}()
		}
	}
	return api.NodeRestoreCreateResult{Job: toRestoreJob(job)}, nil
}

func (m *Module) restoreShow(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeRestoreShowParams)
	var job api.NodeRestoreJob
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		j, ok, err := r.RestoreGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "restore job %s not found", p.ID)
		}
		job = toRestoreJob(j)
		return nil
	})
	return job, err
}

func (m *Module) restoreList(c *module.Call) (any, error) {
	var out []api.NodeRestoreJob
	err := m.Store.Read(c.Ctx, func(r Repo) error {
		list, err := r.RestoreList()
		if err != nil {
			return err
		}
		for _, j := range list {
			out = append(out, toRestoreJob(j))
		}
		return nil
	})
	return api.NodeRestoreListResult{Jobs: out}, err
}

func (m *Module) restoreCancel(c *module.Call) (any, error) {
	p := c.Params.(*api.NodeRestoreCancelParams)
	err := m.Store.Write(c.Ctx, func(r Repo) error {
		j, ok, err := r.RestoreGet(p.ID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.New(fault.NotFound, "restore job %s not found", p.ID)
		}
		switch j.Phase {
		case dn.PhaseSucceeded, dn.PhaseFailed, dn.PhaseCancelled:
			return fault.New(fault.Conflict, "job already %s", j.Phase)
		}
		j.Phase = dn.PhaseCancelled
		j.UpdatedAt = m.now()
		return r.RestorePut(j)
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{}, nil
}

func toInfo(n dn.Node, now int64) api.NodeInfo {
	stale := n.InventoryAsOf == 0 || now-n.InventoryAsOf > 300
	return api.NodeInfo{
		ID: n.ID, Name: n.Name, Labels: n.Labels, Status: string(n.Status), CertFP: n.CertFP,
		JoinedAt: n.JoinedAt, LastSeen: n.LastSeen, AppliedGen: n.AppliedGen, PendingGen: n.PendingGen,
		InventoryAsOf: n.InventoryAsOf, InventoryStale: stale, Capabilities: n.Capabilities,
	}
}

func toSyncJob(j dn.SyncJob) api.NodeSyncJob {
	objs := make([]api.NodeSyncObjectRef, 0, len(j.Objects))
	for _, o := range j.Objects {
		objs = append(objs, api.NodeSyncObjectRef{Kind: o.Kind, Name: o.Name})
	}
	trs := make([]api.NodeTargetResult, 0, len(j.TargetResults))
	for _, t := range j.TargetResults {
		trs = append(trs, api.NodeTargetResult{NodeID: t.NodeID, Phase: string(t.Phase), Error: t.Error, UpdatedAt: t.UpdatedAt})
	}
	return api.NodeSyncJob{ID: j.ID, SourceNodeID: j.SourceNodeID, Targets: j.Targets, Objects: objs, Conflict: string(j.Conflict), Phase: string(j.Phase), Error: j.Error, CreatedBy: j.CreatedBy, CreatedAt: j.CreatedAt, UpdatedAt: j.UpdatedAt, PayloadSHA256: j.PayloadSHA256, TargetResults: trs}
}

func toRestoreJob(j dn.RestoreJob) api.NodeRestoreJob {
	remaps := make([]api.NodeRestoreRemap, 0, len(j.Remaps))
	for _, r := range j.Remaps {
		remaps = append(remaps, api.NodeRestoreRemap{RunAsUser: r.RunAsUser, RunAsGroup: r.RunAsGroup, PathFrom: r.PathFrom, PathTo: r.PathTo, PortFrom: r.PortFrom, PortTo: r.PortTo})
	}
	trs := make([]api.NodeTargetResult, 0, len(j.TargetResults))
	for _, t := range j.TargetResults {
		trs = append(trs, api.NodeTargetResult{NodeID: t.NodeID, Phase: string(t.Phase), Error: t.Error, UpdatedAt: t.UpdatedAt})
	}
	return api.NodeRestoreJob{ID: j.ID, SourceNodeID: j.SourceNodeID, TargetNodeID: j.TargetNodeID, ServiceName: j.ServiceName, Archive: j.Archive, ContentSHA256: j.ContentSHA256, Remaps: remaps, Phase: string(j.Phase), Error: j.Error, CreatedBy: j.CreatedBy, CreatedAt: j.CreatedAt, UpdatedAt: j.UpdatedAt, TargetResults: trs}
}

func certFP(pemOrDER string) string {
	rest := []byte(pemOrDER)
	if b, _ := pem.Decode(rest); b != nil {
		return sha256hex.Sum(b.Bytes)
	}
	return sha256hex.Sum(rest)
}

func (m *Module) selfSignedCA(priv ed25519.PrivateKey, now int64) (string, error) {
	pub := priv.Public().(ed25519.PublicKey)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "AirCreach Platform CA"},
		NotBefore:             time.Unix(now-60, 0),
		NotAfter:              time.Unix(now, 0).Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(m.rand(), tmpl, tmpl, pub, priv)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func issueNodeCert(rnd interface{ Read([]byte) (int, error) }, caPriv ed25519.PrivateKey, caPEM, nodeID, publicKeyPEM string, now int64) (nodeCertPEM, fp string, err error) {
	block, _ := pem.Decode([]byte(caPEM))
	if block == nil {
		return "", "", fmt.Errorf("bad ca pem")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", err
	}
	pub, err := parsePublicKey(publicKeyPEM)
	if err != nil {
		return "", "", err
	}
	var serialBytes [16]byte
	if _, err := io.ReadFull(rnd, serialBytes[:]); err != nil {
		return "", "", err
	}
	serialBytes[0] &= 0x7f
	serial := new(big.Int).SetBytes(serialBytes[:])
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "node:" + nodeID},
		NotBefore:    time.Unix(now-60, 0),
		NotAfter:     time.Unix(now, 0).Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rnd, tmpl, caCert, pub, caPriv)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), sha256hex.Sum(der), nil
}

func parsePublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if b, _ := pem.Decode([]byte(s)); b != nil {
		pub, err := x509.ParsePKIXPublicKey(b.Bytes)
		if err != nil {
			return nil, err
		}
		ed, ok := pub.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("not ed25519")
		}
		return ed, nil
	}
	raw, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("bad ed25519 length")
	}
	return ed25519.PublicKey(raw), nil
}
