package node

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// PeerTunnel is an active bidirectional multiplexed session to one node.
type PeerTunnel interface {
	NodeID() string
	OpenStream(kind dn.StreamKind) (net.Conn, error)
	Close() error
	Closed() <-chan struct{}
}

// TunnelRegistry tracks currently connected Spoke (and local Hub) tunnels
// by node ID, supporting instant lookup and immediate revocation kick.
type TunnelRegistry struct {
	mu      sync.RWMutex
	tunnels map[string]PeerTunnel
}

// NewTunnelRegistry constructs an empty TunnelRegistry.
func NewTunnelRegistry() *TunnelRegistry {
	return &TunnelRegistry{tunnels: map[string]PeerTunnel{}}
}

// Register binds t to nodeID, closing any superseded tunnel for the same node.
func (r *TunnelRegistry) Register(nodeID string, t PeerTunnel) {
	if r == nil || nodeID == "" || t == nil {
		return
	}
	r.mu.Lock()
	prev := r.tunnels[nodeID]
	r.tunnels[nodeID] = t
	r.mu.Unlock()
	if prev != nil && prev != t {
		_ = prev.Close()
	}
}

// Unregister removes t for nodeID only if it is still the registered tunnel.
func (r *TunnelRegistry) Unregister(nodeID string, t PeerTunnel) {
	if r == nil || nodeID == "" {
		return
	}
	r.mu.Lock()
	if cur, ok := r.tunnels[nodeID]; ok && (t == nil || cur == t) {
		delete(r.tunnels, nodeID)
	}
	r.mu.Unlock()
}

// Get returns the active tunnel for nodeID.
func (r *TunnelRegistry) Get(nodeID string) (PeerTunnel, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	t, ok := r.tunnels[nodeID]
	r.mu.RUnlock()
	return t, ok
}

// Kick immediately closes and unregisters any active tunnel for nodeID.
func (r *TunnelRegistry) Kick(nodeID string) bool {
	if r == nil || nodeID == "" {
		return false
	}
	r.mu.Lock()
	t, ok := r.tunnels[nodeID]
	if ok {
		delete(r.tunnels, nodeID)
	}
	r.mu.Unlock()
	if ok && t != nil {
		_ = t.Close()
	}
	return ok
}

// KickAll immediately closes and unregisters every active tunnel.
func (r *TunnelRegistry) KickAll() {
	if r == nil {
		return
	}
	r.mu.Lock()
	list := make([]PeerTunnel, 0, len(r.tunnels))
	for _, t := range r.tunnels {
		if t != nil {
			list = append(list, t)
		}
	}
	clear(r.tunnels)
	r.mu.Unlock()
	for _, t := range list {
		_ = t.Close()
	}
}

// OnlineIDs returns the IDs of all nodes with an active tunnel.
func (r *TunnelRegistry) OnlineIDs() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	out := make([]string, 0, len(r.tunnels))
	for id := range r.tunnels {
		out = append(out, id)
	}
	r.mu.RUnlock()
	return out
}

// ControlHello is the first frame sent by a Spoke on StreamControl (0x01).
type ControlHello struct {
	NodeID       string   `json:"node_id"`
	AgentVersion string   `json:"agent_version,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
	AppliedGen   int64    `json:"applied_gen,omitempty"`
}

// ControlWelcome is the Hub's reply to ControlHello on StreamControl (0x01).
type ControlWelcome struct {
	HubTimeUnix         int64               `json:"hub_time_unix"`
	TelemetryIntervalMS int                 `json:"telemetry_interval_ms"`
	CertRenewNeeded     bool                `json:"cert_renew_needed,omitempty"`
	SSOKeys             []port.SSOVerifyKey `json:"sso_keys,omitempty"`
}

// CertRenewRequest asks the Hub to sign a fresh 30-day leaf certificate
// for a newly generated Ed25519 public key on StreamControl.
type CertRenewRequest struct {
	PublicKeyHex string `json:"public_key_hex"`
}

// CertRenewResponse carries the newly issued certificate and fingerprint.
type CertRenewResponse struct {
	NodeCertPEM string `json:"node_cert_pem"`
	CertFP      string `json:"cert_fp"`
}

// BlobHeader is the metadata frame sent at the start of StreamBlob (0x05).
type BlobHeader struct {
	Op            string            `json:"op"` // "stage_restore" | "fetch_archive"
	JobID         string            `json:"job_id"`
	Service       string            `json:"service"`
	Archive       string            `json:"archive"`
	Size          int64             `json:"size,omitempty"`
	ContentSHA256 string            `json:"content_sha256,omitempty"`
	Remaps        []dn.RestoreRemap `json:"remaps,omitempty"`
}

// BlobAck is the completion frame returned on StreamBlob (0x05).
type BlobAck struct {
	OK            bool   `json:"ok"`
	Size          int64  `json:"size,omitempty"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
	Error         string `json:"error,omitempty"`
}

// TelemetrySink consumes raw telemetry payloads pushed by Spokes on StreamTelemetry.
type TelemetrySink func(ctx context.Context, nodeID string, payload []byte)

// CheckNodeCert verifies fail-closed that nodeID exists, is not revoked, and
// presents a non-empty certFP matching either the current CertFP or PrevCertFP
// (during atomic leaf rotation).
func (m *Module) CheckNodeCert(ctx context.Context, nodeID, certFP string) error {
	if certFP == "" {
		return fault.User(fault.Denied, "err.detail.node.node_missing_client_certificate_fingerprint", map[string]string{"node": fmt.Sprint(nodeID)}, "node %s missing client certificate fingerprint", nodeID)
	}
	return m.Store.Read(ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(nodeID)
		if err != nil {
			return err
		}
		if !ok || n.Status == dn.StatusRevoked {
			return fault.User(fault.Denied, "err.detail.node.revoked_or_unknown", map[string]string{"node": fmt.Sprint(nodeID)}, "node %s revoked or unknown", nodeID)
		}
		if n.CertFP == "" {
			return fault.User(fault.Denied, "err.detail.node.node_enrolled_certificate_fingerprint", map[string]string{"node": fmt.Sprint(nodeID)}, "node %s has no enrolled certificate fingerprint", nodeID)
		}
		if n.CertFP != certFP && (n.PrevCertFP == "" || n.PrevCertFP != certFP) {
			return fault.User(fault.Denied, "err.detail.node.certificate_fingerprint_mismatch", map[string]string{"node": fmt.Sprint(nodeID)}, "node %s certificate fingerprint mismatch", nodeID)
		}
		return nil
	})
}

// ClearPrevCertFP retires the previous rotation slot once a Spoke connects with
// its newly issued CertFP.
func (m *Module) ClearPrevCertFP(ctx context.Context, nodeID, activeCertFP string) {
	if nodeID == "" || activeCertFP == "" {
		return
	}
	_ = m.Store.Write(ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(nodeID)
		if err != nil || !ok || n.PrevCertFP == "" || n.CertFP != activeCertFP {
			return err
		}
		n.PrevCertFP = ""
		return r.NodePut(n)
	})
}

// RenewNodeCert issues a fresh 30-day leaf certificate for an active node's
// new public key and atomically rotates PrevCertFP <- CertFP <- newFP.
func (m *Module) RenewNodeCert(ctx context.Context, nodeID, pubHex string) (CertRenewResponse, error) {
	var out CertRenewResponse
	now := m.now()
	err := m.Store.Write(ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(nodeID)
		if err != nil {
			return err
		}
		if !ok || n.Status == dn.StatusRevoked {
			return fault.User(fault.Denied, "err.detail.node.revoked_or_unknown", map[string]string{"node": fmt.Sprint(nodeID)}, "node %s revoked or unknown", nodeID)
		}
		privRaw, caPEM, haveKey, err := m.platformKeyGet(r)
		if err != nil {
			return err
		}
		if !haveKey {
			return fault.User(fault.Internal, "err.detail.node.hub_signing_key_missing", nil, "hub signing key missing")
		}
		certPEM, fp, err := issueNodeCert(m.rand(), ed25519.PrivateKey(privRaw), caPEM, nodeID, pubHex, now)
		if err != nil {
			return fault.User(fault.Internal, "err.detail.node.issue_renewed_cert", nil, "issue renewed cert: %v", err)
		}
		n.PrevCertFP = n.CertFP
		n.CertFP = fp
		n.PublicKey = pubHex
		if err := r.NodePut(n); err != nil {
			return err
		}
		out = CertRenewResponse{NodeCertPEM: certPEM, CertFP: fp}
		return nil
	})
	return out, err
}

// MakeLocalOp binds a control dispatcher into a LocalOpFunc using NodeTunnelPrincipal.
// The tunnel admits the request; Dispatch runs the handler as Acting.
func (m *Module) MakeLocalOp(dispatch func(context.Context, module.Caller, string, api.Request, func(api.Response) bool)) LocalOpFunc {
	return func(opCtx context.Context, req api.Request, send func(api.Response) bool) api.Response {
		var final api.Response
		caller := module.InternalCaller(module.NodeTunnelPrincipal)
		id := m.Env.IDs.New()
		dispatch(opCtx, caller, id, req, func(r api.Response) bool {
			if r.More {
				return send(r)
			}
			final = r
			return true
		})
		return final
	}
}

// MakeSessionStream binds a control dispatcher into a StreamSession (0x04) handler
// on the Spoke using NodeTunnelPrincipal.
func (m *Module) MakeSessionStream(dispatch func(context.Context, module.Caller, string, api.Request, func(api.Response) bool)) func(context.Context, net.Conn) {
	return func(ctx context.Context, st net.Conn) {
		raw, err := api.ReadFrame(st)
		if err != nil {
			return
		}
		var req api.Request
		if err := api.DecodeStrict(raw, &req); err != nil {
			_ = api.WriteFrame(st, api.Response{Error: api.AsError(err)})
			return
		}
		rctx := module.WithInbound(ctx, func() ([]byte, error) { return api.ReadFrame(st) })
		caller := module.InternalCaller(module.NodeTunnelPrincipal)
		dispatch(rctx, caller, m.Env.IDs.New(), req, func(r api.Response) bool {
			return api.WriteFrame(st, r) == nil
		})
	}
}

// SaveRenewedCert persists a rotated leaf certificate and private key on a Spoke.
func (m *Module) SaveRenewedCert(ctx context.Context, certPEM, keyPEM string) error {
	return m.Store.Write(ctx, func(r Repo) error {
		st, err := m.hubGet(r)
		if err != nil {
			return err
		}
		st.NodeCertPEM = certPEM
		st.NodeKeyPEM = keyPEM
		return m.hubPut(r, st)
	})
}
