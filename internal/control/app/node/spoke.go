package node

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
)

// SessionPeer is the hub connection used by a spoke loop.
type SessionPeer interface {
	Heartbeat(ctx context.Context, p api.NodeHeartbeatParams) (api.NodeHeartbeatResult, error)
	WorkReport(ctx context.Context, p api.NodeWorkReportParams) error
	DesiredAck(ctx context.Context, p api.NodeDesiredAckParams) error
	Close() error
}

// DialFunc opens an mTLS session to the hub.
type DialFunc func(ctx context.Context, endpoint, caPEM, certPEM, keyPEM string) (SessionPeer, error)

// SpokeLoop is the node→hub session: heartbeat, desired apply, work, reconnect.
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
		endpoint, ca, cert, key, nodeID string
		hbSec, applied                  int
		appliedGen                      int64
	}
	err := s.Module.Store.Read(ctx, func(r Repo) error {
		h, err := r.HubGet()
		if err != nil {
			return err
		}
		if h.NodeID == "" || h.HubEndpoint == "" || h.NodeCertPEM == "" || h.NodeKeyPEM == "" || h.CACertPEM == "" {
			return fmt.Errorf("spoke not enrolled")
		}
		st.endpoint, st.ca, st.cert, st.key, st.nodeID = h.HubEndpoint, h.CACertPEM, h.NodeCertPEM, h.NodeKeyPEM, h.NodeID
		st.hbSec = h.HeartbeatSec
		if st.hbSec <= 0 {
			st.hbSec = 30
		}
		return nil
	})
	if err != nil {
		return err
	}
	// applied gen tracked locally from hub state via last heartbeat ack path:
	// read from a node row if this machine is also hub; else keep in-memory from prior ack.
	peer, err := s.Dial(ctx, st.endpoint, st.ca, st.cert, st.key)
	if err != nil {
		return err
	}
	defer peer.Close()

	hubPub, err := publicFromCAPEM(st.ca)
	if err != nil {
		return err
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.Module.FlushPendingConfirms(ctx, peer); err != nil {
			return err
		}
		hb, err := peer.Heartbeat(ctx, api.NodeHeartbeatParams{NodeID: st.nodeID, AppliedGen: st.appliedGen, Capabilities: s.Caps})
		if err != nil {
			return err
		}
		if hb.Desired != nil {
			gen, err := s.Module.ApplyDesired(ctx, st.nodeID, *hb.Desired, hubPub, st.appliedGen)
			ack := api.NodeDesiredAckParams{NodeID: st.nodeID, Generation: hb.Desired.Generation, OK: err == nil}
			if err != nil {
				ack.Error = err.Error()
			} else {
				st.appliedGen = gen
			}
			if aerr := peer.DesiredAck(ctx, ack); aerr != nil {
				return aerr
			}
		}
		for _, w := range hb.Work {
			for _, wr := range s.Module.ExecuteWorkReports(ctx, w) {
				rep := api.NodeWorkReportParams{NodeID: st.nodeID, WorkID: w.ID, OK: wr.OK, Error: wr.Error, PayloadJSON: wr.PayloadJSON, PayloadSHA256: wr.PayloadSHA256, ChunkIndex: wr.ChunkIndex, ChunkTotal: wr.ChunkTotal}
				if err := peer.WorkReport(ctx, rep); err != nil {
					return err
				}
			}
		}
		sleep := time.Duration(st.hbSec) * time.Second
		if hb.OfflineSec > 0 && sleep > time.Duration(hb.OfflineSec)*time.Second/3 {
			sleep = time.Duration(hb.OfflineSec) * time.Second / 3
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(sleep):
		}
	}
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

// Ensure unused import kept when encoding/json used by tests via this file - actually not used here.
var _ = json.Marshal
