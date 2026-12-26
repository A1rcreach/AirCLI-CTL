package node

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/resilience"
)

// SessionPeer is the hub connection used by a spoke loop.
type SessionPeer interface {
	Heartbeat(ctx context.Context, p api.NodeHeartbeatParams) (api.NodeHeartbeatResult, error)
	WorkReport(ctx context.Context, p api.NodeWorkReportParams) error
	DesiredAck(ctx context.Context, p api.NodeDesiredAckParams) error
	InventoryReport(ctx context.Context, p api.NodeInventoryReportParams) error
	HostCapabilitiesReport(ctx context.Context, p api.NodeHostCapabilitiesReportParams) error
	NotifyReport(ctx context.Context, p api.NodeNotifyReportParams) (api.NodeNotifyReportResult, error)
	BackupGrant(ctx context.Context, p api.NodeBackupGrantParams) (api.NodeBackupGrantResult, error)
	BackupReport(ctx context.Context, p api.NodeBackupReportParams) error
	Close() error
}

// MuxPeer extends SessionPeer for multiplexed yamux tunnels capable of
// control-stream handshakes, certificate renewal, and inbound Hub->Spoke streams.
type MuxPeer interface {
	SessionPeer
	Hello(ctx context.Context, h ControlHello) (ControlWelcome, error)
	RenewCert(ctx context.Context, req CertRenewRequest) (CertRenewResponse, error)
	AcceptInbound(ctx context.Context, handler func(kind dn.StreamKind, st net.Conn)) error
	OpenStream(kind dn.StreamKind) (net.Conn, error)
}

// DialFunc opens an mTLS session to the hub.
type DialFunc func(ctx context.Context, endpoint, caPEM, certPEM, keyPEM string) (SessionPeer, error)

// inprocPeer is the in-process SessionPeer used by the local Hub node.
type inprocPeer struct {
	Hub    *Module
	NodeID string
}

func (p *inprocPeer) Heartbeat(ctx context.Context, params api.NodeHeartbeatParams) (api.NodeHeartbeatResult, error) {
	out, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeHeartbeat, &params)
	if err != nil {
		return api.NodeHeartbeatResult{}, err
	}
	return out.(api.NodeHeartbeatResult), nil
}

func (p *inprocPeer) WorkReport(ctx context.Context, params api.NodeWorkReportParams) error {
	_, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeWorkReport, &params)
	return err
}

func (p *inprocPeer) DesiredAck(ctx context.Context, params api.NodeDesiredAckParams) error {
	_, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeDesiredAck, &params)
	return err
}

func (p *inprocPeer) InventoryReport(ctx context.Context, params api.NodeInventoryReportParams) error {
	_, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeInventoryReport, &params)
	return err
}

func (p *inprocPeer) HostCapabilitiesReport(ctx context.Context, params api.NodeHostCapabilitiesReportParams) error {
	_, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeHostCapabilitiesReport, &params)
	return err
}

func (p *inprocPeer) NotifyReport(ctx context.Context, params api.NodeNotifyReportParams) (api.NodeNotifyReportResult, error) {
	out, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeNotifyReport, &params)
	if err != nil {
		return api.NodeNotifyReportResult{}, err
	}
	return out.(api.NodeNotifyReportResult), nil
}

func (p *inprocPeer) BackupGrant(ctx context.Context, params api.NodeBackupGrantParams) (api.NodeBackupGrantResult, error) {
	out, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeBackupGrant, &params)
	if err != nil {
		return api.NodeBackupGrantResult{}, err
	}
	return out.(api.NodeBackupGrantResult), nil
}

func (p *inprocPeer) BackupReport(ctx context.Context, params api.NodeBackupReportParams) error {
	_, err := p.Hub.SessionCall(ctx, p.NodeID, api.OpNodeBackupReport, &params)
	return err
}

func (p *inprocPeer) Close() error { return nil }

// SpokeLoop is the node→hub session: persistent mTLS yamux tunnel, control
// handshake, inventory/desired sync, work execution, and reconnect.
// When this host is the Hub, it drives the local directory node in-process
// via InprocTunnel without mTLS loopback.
type SpokeLoop struct {
	Module       *Module
	Dial         DialFunc
	MinSleep     time.Duration
	MaxSleep     time.Duration
	JitterSample func() float64
	Sleep        func(ctx context.Context, d time.Duration) error
}

func (s *SpokeLoop) nextJitter() float64 {
	if s.JitterSample != nil {
		return s.JitterSample()
	}
	if s.Module != nil && s.Module.Env.IDs != nil {
		b := s.Module.Env.IDs.Secret(2)
		if len(b) == 2 {
			v := (uint16(b[0]) << 8) | uint16(b[1])
			return float64(v) / 65536.0
		}
	}
	return 0.5
}

// Run until ctx is cancelled. Reconnects with jittered exponential backoff via
// internal/primitive/resilience.BackoffConfig.
func (s *SpokeLoop) Run(ctx context.Context) error {
	if s.MinSleep <= 0 {
		s.MinSleep = time.Second
	}
	if s.MaxSleep <= 0 {
		s.MaxSleep = 30 * time.Second
	}
	cfg := resilience.BackoffConfig{
		Base:           s.MinSleep,
		Max:            s.MaxSleep,
		JitterFraction: 0.25,
	}
	attempt := 0
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := s.sessionOnce(ctx)
		if err == nil || ctx.Err() != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			attempt = 0
			continue
		}
		wait := cfg.Delay(attempt, s.nextJitter())
		attempt++
		if s.Sleep != nil {
			if serr := s.Sleep(ctx, wait); serr != nil {
				return serr
			}
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

func (s *SpokeLoop) sessionOnce(ctx context.Context) error {
	var st struct {
		mode                            dn.HubMode
		endpoint, ca, cert, key, nodeID string
		hbSec                           int
		appliedGen                      int64
	}
	err := s.Module.Store.Read(ctx, func(r Repo) error {
		h, err := s.Module.hubGet(r)
		if err != nil {
			return err
		}
		st.mode, st.nodeID = h.Mode, h.NodeID
		st.endpoint, st.ca, st.cert, st.key = h.HubEndpoint, h.CACertPEM, h.NodeCertPEM, h.NodeKeyPEM
		st.hbSec = h.HeartbeatSec
		st.appliedGen = h.AppliedGen
		if st.hbSec <= 0 {
			st.hbSec = 30
		}
		return nil
	})
	if err != nil {
		return err
	}

	if st.mode == dn.HubOn {
		if st.nodeID == "" {
			return fault.User(fault.Internal, "err.detail.node.hub_node_id_missing", nil, "hub local node_id missing")
		}
		lt := NewInprocTunnel(ctx, st.nodeID, s.Module)
		s.Module.Registry().Register(st.nodeID, lt)
		if s.Module.BackupBridge != nil {
			s.Module.BackupBridge.ResetSpokeDispatch(st.nodeID)
		}
		defer func() {
			s.Module.Registry().Unregister(st.nodeID, lt)
			_ = lt.Close()
		}()
		return s.drivePeer(ctx, &inprocPeer{Hub: s.Module, NodeID: st.nodeID}, st.nodeID, st.ca, st.hbSec, st.appliedGen, true)
	}

	if st.nodeID == "" || st.endpoint == "" || st.cert == "" || st.key == "" || st.ca == "" {
		return fault.User(fault.Invalid, "err.detail.node.spoke_not_enrolled", nil, "spoke not enrolled")
	}
	peer, err := s.Dial(ctx, st.endpoint, st.ca, st.cert, st.key)
	if err != nil {
		return err
	}
	defer peer.Close()
	return s.drivePeer(ctx, peer, st.nodeID, st.ca, st.hbSec, st.appliedGen, false)
}

func (s *SpokeLoop) drivePeer(ctx context.Context, peer SessionPeer, nodeID, caPEM string, hbSec int, appliedGen int64, localHub bool) error {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if !localHub {
		s.Module.setSpokeStop(func() {
			cancel()
			_ = peer.Close()
		})
		defer s.Module.setSpokeStop(nil)
	}

	var hubPub ed25519.PublicKey
	if caPEM != "" {
		var err error
		hubPub, err = publicFromCAPEM(caPEM)
		if err != nil && !localHub {
			return err
		}
	}

	inboundErr := make(chan error, 1)
	telInterval := 2 * time.Second
	var peerWG sync.WaitGroup
	defer func() {
		cancel()
		_ = peer.Close()
		peerWG.Wait()
	}()
	var muxPeer MuxPeer
	if mp, ok := peer.(MuxPeer); ok {
		muxPeer = mp
		welcome, err := mp.Hello(sctx, ControlHello{NodeID: nodeID, AppliedGen: appliedGen})
		if err != nil {
			return err
		}
		if welcome.TelemetryIntervalMS > 0 {
			telInterval = time.Duration(welcome.TelemetryIntervalMS) * time.Millisecond
		}
		if welcome.CertRenewNeeded {
			if err := s.rotateLeafCert(sctx, mp); err != nil {
				return err
			}
			// Reconnect immediately using the newly rotated 30-day leaf cert.
			return nil
		}
		if len(welcome.SSOKeys) > 0 && s.Module.SyncSSOKeys != nil {
			_ = s.Module.SyncSSOKeys(sctx, welcome.SSOKeys)
		}
		peerWG.Add(1)
		go func() {
			defer peerWG.Done()
			inboundErr <- mp.AcceptInbound(sctx, func(kind dn.StreamKind, st net.Conn) {
				peerWG.Add(1)
				go func() {
					defer peerWG.Done()
					s.Module.HandleInboundStream(sctx, kind, st)
				}()
			})
		}()
	}
	if !localHub && s.Module.RunHostMetrics != nil {
		peerWG.Add(1)
		go func() {
			defer peerWG.Done()
			s.pushTelemetryLoop(sctx, muxPeer, telInterval)
		}()
	}

	for {
		if err := sctx.Err(); err != nil {
			return err
		}
		if err := s.Module.FlushPendingConfirms(sctx, peer); err != nil {
			return err
		}
		s.Module.PushInventory(sctx, peer, nodeID)
		_ = s.Module.PushHostCapabilities(sctx, peer, nodeID)
		if !localHub && s.Module.NotifyForwardSource != nil {
			_ = s.Module.NotifyForwardSource.FlushToHub(sctx, peer)
		}
		hb, err := peer.Heartbeat(sctx, api.NodeHeartbeatParams{NodeID: nodeID, AppliedGen: appliedGen})
		if err != nil {
			return err
		}
		if hb.Desired != nil {
			if hubPub == nil {
				return fault.User(fault.Internal, "err.detail.node.hub_signing_key", nil, "hub signing public key unavailable")
			}
			gen, err := s.Module.ApplyDesired(sctx, nodeID, *hb.Desired, hubPub, appliedGen)
			ack := api.NodeDesiredAckParams{NodeID: nodeID, Generation: hb.Desired.Generation, OK: err == nil}
			if err != nil {
				ack.Error = err.Error()
			} else {
				appliedGen = gen
				_ = s.saveAppliedGen(sctx, gen)
			}
			if aerr := peer.DesiredAck(sctx, ack); aerr != nil {
				return aerr
			}
		}
		for _, w := range hb.Work {
			if dn.WorkKind(w.Kind) == dn.WorkBackupRun || dn.WorkKind(w.Kind) == dn.WorkBackupRestore {
				if err := s.Module.ExecuteBackupWork(sctx, peer, nodeID, w); err != nil && sctx.Err() != nil {
					return err
				}
				continue
			}
			ok, payload, sha, errMsg := s.Module.ExecuteWork(sctx, w)
			rep := api.NodeWorkReportParams{
				NodeID: nodeID, WorkID: w.ID, OK: ok, Error: errMsg,
				PayloadJSON: payload, PayloadSHA256: sha,
			}
			if err := peer.WorkReport(sctx, rep); err != nil {
				return err
			}
		}
		sleep := time.Duration(hbSec) * time.Second
		if hb.OfflineSec > 0 && sleep > time.Duration(hb.OfflineSec)*time.Second/3 {
			sleep = time.Duration(hb.OfflineSec) * time.Second / 3
		}
		select {
		case <-sctx.Done():
			return sctx.Err()
		case err := <-inboundErr:
			return err
		case <-time.After(sleep):
		}
	}
}

func (s *SpokeLoop) pushTelemetryLoop(ctx context.Context, mp MuxPeer, interval time.Duration) {
	if mp == nil || s.Module.RunHostMetrics == nil {
		return
	}
	var st net.Conn
	defer func() {
		if st != nil {
			_ = st.Close()
		}
	}()
	_ = s.Module.RunHostMetrics(ctx, interval, func(raw []byte) error {
		if len(raw) == 0 {
			return nil
		}
		// Feed the spoke's local read-only telemetry state from the same single
		// daemon stream so /metrics works without opening a duplicate stream.
		if s.Module.Telemetry != nil {
			s.Module.Telemetry(ctx, dn.LocalNodeID, raw)
		}
		if st == nil {
			var err error
			st, err = mp.OpenStream(dn.StreamTelemetry)
			if err != nil {
				st = nil
				return nil
			}
		}
		// raw is already encoded JSON bytes; wrap as json.RawMessage so WriteFrame
		// does not base64-encode it as a JSON string.
		if err := api.WriteFrame(st, json.RawMessage(raw)); err != nil {
			_ = st.Close()
			st = nil
		}
		return nil
	})
}

func (s *SpokeLoop) saveAppliedGen(ctx context.Context, gen int64) error {
	return s.Module.Store.Write(ctx, func(r Repo) error {
		st, err := s.Module.hubGet(r)
		if err != nil {
			return err
		}
		st.AppliedGen = gen
		return s.Module.hubPut(r, st)
	})
}

func (s *SpokeLoop) rotateLeafCert(ctx context.Context, mp MuxPeer) error {
	pub, priv, err := platsign.Generate(s.Module.rand())
	if err != nil {
		return err
	}
	res, err := mp.RenewCert(ctx, CertRenewRequest{PublicKeyHex: hex.EncodeToString(pub)})
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(ed25519.PrivateKey(priv))
	if err != nil {
		return err
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return s.Module.SaveRenewedCert(ctx, res.NodeCertPEM, keyPEM)
}

func publicFromCAPEM(caPEM string) (ed25519.PublicKey, error) {
	block, _ := pem.Decode([]byte(caPEM))
	if block == nil {
		return nil, fault.User(fault.Invalid, "err.detail.node.bad_ca_pem", nil, "bad ca pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, fault.User(fault.Invalid, "err.detail.node.ca_not_ed25519", nil, "ca not ed25519")
	}
	return pub, nil
}

// HubSigningPublic returns the ed25519 public key of the platform signing key.
func HubSigningPublic(priv []byte) (ed25519.PublicKey, error) {
	return platsign.PublicFromPrivate(ed25519.PrivateKey(priv))
}
