package node

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
)

// SessionPeer is the hub connection used by a spoke loop.
type SessionPeer interface {
	Heartbeat(ctx context.Context, p api.NodeHeartbeatParams) (api.NodeHeartbeatResult, error)
	WorkReport(ctx context.Context, p api.NodeWorkReportParams) error
	DesiredAck(ctx context.Context, p api.NodeDesiredAckParams) error
	InventoryReport(ctx context.Context, p api.NodeInventoryReportParams) error
	Close() error
}

// MuxPeer extends SessionPeer for multiplexed yamux tunnels capable of
// control-stream handshakes, certificate renewal, and inbound Hub->Spoke streams.
type MuxPeer interface {
	SessionPeer
	Hello(ctx context.Context, h ControlHello) (ControlWelcome, error)
	RenewCert(ctx context.Context, req CertRenewRequest) (CertRenewResponse, error)
	AcceptInbound(ctx context.Context, handler func(kind byte, st net.Conn)) error
}

// DialFunc opens an mTLS session to the hub.
type DialFunc func(ctx context.Context, endpoint, caPEM, certPEM, keyPEM string) (SessionPeer, error)

// SpokeLoop is the node→hub session: heartbeat, desired apply, work, reconnect.
// When this host is the Hub, it drives the local directory node in-process
// (no mTLS loopback) through the same SessionCall / ExecuteWork / report path.
type SpokeLoop struct {
	Module   *Module
	Dial     DialFunc
	Caps     []string
	MinSleep time.Duration
	MaxSleep time.Duration
}

// Run until ctx is cancelled. Reconnects with exponential backoff on failure.
func (s *SpokeLoop) Run(ctx context.Context) error {
	if s.MinSleep <= 0 {
		s.MinSleep = time.Second
	}
	if s.MaxSleep <= 0 {
		s.MaxSleep = 30 * time.Second
	}
	backoff := s.MinSleep
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := s.sessionOnce(ctx)
		if err == nil || ctx.Err() != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			backoff = s.MinSleep
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
			if backoff < s.MaxSleep {
				backoff *= 2
				if backoff > s.MaxSleep {
					backoff = s.MaxSleep
				}
			}
		}
	}
}

func (s *SpokeLoop) sessionOnce(ctx context.Context) error {
	var st struct {
		mode                            dn.HubMode
		endpoint, ca, cert, key, nodeID string
		hbSec                           int
	}
	err := s.Module.Store.Read(ctx, func(r Repo) error {
		h, err := s.Module.hubGet(r)
		if err != nil {
			return err
		}
		st.mode, st.nodeID = h.Mode, h.NodeID
		st.endpoint, st.ca, st.cert, st.key = h.HubEndpoint, h.CACertPEM, h.NodeCertPEM, h.NodeKeyPEM
		st.hbSec = h.HeartbeatSec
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
			return fmt.Errorf("hub local node_id missing")
		}
		lt := NewInprocTunnel(ctx, st.nodeID, s.Module)
		s.Module.Registry().Register(st.nodeID, lt)
		defer func() {
			s.Module.Registry().Unregister(st.nodeID, lt)
			_ = lt.Close()
		}()
		return s.drivePeer(ctx, &InprocPeer{Hub: s.Module, NodeID: st.nodeID}, st.nodeID, st.ca, st.hbSec, true)
	}

	if st.nodeID == "" || st.endpoint == "" || st.cert == "" || st.key == "" || st.ca == "" {
		return fmt.Errorf("spoke not enrolled")
	}
	peer, err := s.Dial(ctx, st.endpoint, st.ca, st.cert, st.key)
	if err != nil {
		return err
	}
	defer peer.Close()
	return s.drivePeer(ctx, peer, st.nodeID, st.ca, st.hbSec, false)
}

// drivePeer runs heartbeat / desired / work / report against peer until ctx ends.
// Every node (hub local and remote) pushes the same inventory snapshot before
// heartbeat; inventory generation/report failures never abort the session.
func (s *SpokeLoop) drivePeer(ctx context.Context, peer SessionPeer, nodeID, caPEM string, hbSec int, localHub bool) error {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if !localHub {
		s.Module.spokeStop = func() {
			cancel()
			_ = peer.Close()
		}
		defer func() { s.Module.spokeStop = nil }()
	}

	var appliedGen int64
	var hubPub ed25519.PublicKey
	if caPEM != "" {
		var err error
		hubPub, err = publicFromCAPEM(caPEM)
		if err != nil && !localHub {
			return err
		}
	}

	inboundErr := make(chan error, 1)
	if mp, ok := peer.(MuxPeer); ok {
		welcome, err := mp.Hello(sctx, ControlHello{NodeID: nodeID, Capabilities: s.Caps, AppliedGen: appliedGen})
		if err != nil {
			return err
		}
		if welcome.CertRenewNeeded {
			if err := s.rotateLeafCert(sctx, mp); err != nil {
				return err
			}
			// Reconnect immediately using the newly rotated 30-day leaf cert.
			return nil
		}
		go func() {
			inboundErr <- mp.AcceptInbound(sctx, func(kind byte, st net.Conn) {
				go s.Module.HandleInboundStream(sctx, kind, st)
			})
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
		hb, err := peer.Heartbeat(sctx, api.NodeHeartbeatParams{NodeID: nodeID, AppliedGen: appliedGen, Capabilities: s.Caps})
		if err != nil {
			return err
		}
		if hb.Desired != nil {
			if hubPub == nil {
				return fmt.Errorf("hub signing public key unavailable")
			}
			gen, err := s.Module.ApplyDesired(sctx, nodeID, *hb.Desired, hubPub, appliedGen)
			ack := api.NodeDesiredAckParams{NodeID: nodeID, Generation: hb.Desired.Generation, OK: err == nil}
			if err != nil {
				ack.Error = err.Error()
			} else {
				appliedGen = gen
			}
			if aerr := peer.DesiredAck(sctx, ack); aerr != nil {
				return aerr
			}
		}
		for _, w := range hb.Work {
			for _, wr := range s.Module.ExecuteWorkReports(sctx, w) {
				rep := api.NodeWorkReportParams{NodeID: nodeID, WorkID: w.ID, OK: wr.OK, Error: wr.Error, PayloadJSON: wr.PayloadJSON, PayloadSHA256: wr.PayloadSHA256, ChunkIndex: wr.ChunkIndex, ChunkTotal: wr.ChunkTotal}
				if err := peer.WorkReport(sctx, rep); err != nil {
					return err
				}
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
		return nil, fmt.Errorf("bad ca pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("ca not ed25519")
	}
	return pub, nil
}

// HubSigningPublic returns the ed25519 public key of the platform signing key.
func HubSigningPublic(priv []byte) (ed25519.PublicKey, error) {
	return platsign.PublicFromPrivate(ed25519.PrivateKey(priv))
}
