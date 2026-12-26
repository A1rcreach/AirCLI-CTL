package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/mux"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

const maxHubInboundStreams = 64

// NodeSession is the hub listener for node mTLS sessions (and bootstrap join).
type NodeSession struct {
	Module *nodemod.Module
	Log    *slog.Logger
	// LoadMaterial returns current hub server cert/key/CA PEMs.
	LoadMaterial func(ctx context.Context) (caPEM, certPEM, keyPEM string, err error)

	tlsMu     sync.Mutex
	tlsKey    string
	tlsConfig *tls.Config
}

func (s *NodeSession) getTLSConfig(ctx context.Context) (*tls.Config, error) {
	caPEM, certPEM, keyPEM, err := s.LoadMaterial(ctx)
	if err != nil {
		return nil, err
	}
	key := sha256hex.Sum([]byte(caPEM + "\x00" + certPEM + "\x00" + keyPEM))
	s.tlsMu.Lock()
	if s.tlsKey == key && s.tlsConfig != nil {
		cfg := s.tlsConfig.Clone()
		s.tlsMu.Unlock()
		return cfg, nil
	}
	s.tlsMu.Unlock()

	cfg, err := hubTLSConfig(caPEM, certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	s.tlsMu.Lock()
	s.tlsKey = key
	s.tlsConfig = cfg.Clone()
	s.tlsMu.Unlock()
	return cfg, nil
}

// Serve accepts connections until ctx is done or the listener closes.
func (s *NodeSession) Serve(ctx context.Context, ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		go s.handle(ctx, c)
	}
}

func (s *NodeSession) handle(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	_ = raw.SetDeadline(s.Module.Env.Clock.Now().Add(60 * time.Second))
	tlsCfg, err := s.getTLSConfig(ctx)
	if err != nil {
		s.logErr("tls config", err)
		return
	}
	tc := tls.Server(raw, tlsCfg)
	if err := tc.Handshake(); err != nil {
		s.logErr("handshake", err)
		return
	}
	var leaf *x509.Certificate
	nodeID := ""
	if st := tc.ConnectionState(); len(st.PeerCertificates) > 0 {
		leaf = st.PeerCertificates[0]
		cn := leaf.Subject.CommonName
		if strings.HasPrefix(cn, "node:") {
			nodeID = strings.TrimPrefix(cn, "node:")
		}
	}
	// Bootstrap join (unauthenticated mTLS client): single request/response then close.
	if nodeID == "" {
		_ = tc.SetDeadline(s.Module.Env.Clock.Now().Add(30 * time.Second))
		rawFrame, err := api.ReadFrame(tc)
		if err != nil {
			return
		}
		var req api.Request
		if err := json.Unmarshal(rawFrame, &req); err != nil {
			_ = api.WriteFrame(tc, api.Response{Error: api.ErrorText(api.CodeInvalid, api.Detail("err.detail.node.bad_request"), "bad request")})
			return
		}
		if req.Op != api.OpNodeJoin {
			_ = api.WriteFrame(tc, api.Response{ID: req.ID, Error: api.ErrorText(api.CodeDenied, api.Detail("err.detail.node.client_cert_required"), "client certificate required")})
			return
		}
		_ = api.WriteFrame(tc, s.dispatch(ctx, "", req))
		return
	}

	// Authenticated mTLS Spoke: verify cert is not revoked, then upgrade to yamux.
	leafFP := sha256hex.Sum(leaf.Raw)
	if err := s.Module.CheckNodeCert(ctx, nodeID, leafFP); err != nil {
		s.logErr("cert check", err)
		return
	}
	s.Module.ClearPrevCertFP(ctx, nodeID, leafFP)
	_ = tc.SetDeadline(time.Time{})
	sess, err := mux.Server(tc, &mux.Config{Now: s.Module.Env.Clock.Now})
	if err != nil {
		s.logErr("mux server", err)
		return
	}
	defer sess.Close()
	tunnel := &MuxTunnel{id: nodeID, sess: sess}
	s.Module.Registry().Register(nodeID, tunnel)
	if s.Module.BackupBridge != nil {
		s.Module.BackupBridge.ResetSpokeDispatch(nodeID)
	}
	defer s.Module.Registry().Unregister(nodeID, tunnel)

	go func() {
		select {
		case <-ctx.Done():
			_ = sess.Close()
		case <-sess.CloseChan():
		}
	}()

	sem := make(chan struct{}, maxHubInboundStreams)
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		typ, st, err := sess.AcceptTyped()
		if err != nil {
			return
		}
		kind := dn.StreamKind(typ)
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			_ = st.Close()
			return
		}
		wg.Add(1)
		go func(k dn.StreamKind, c net.Conn) {
			defer wg.Done()
			defer func() { <-sem }()
			defer c.Close()
			switch k {
			case dn.StreamControl:
				s.handleControlStream(ctx, nodeID, leaf, c)
			case dn.StreamTelemetry:
				s.handleTelemetryStream(ctx, nodeID, c)
			case dn.StreamBlob:
				s.Module.HandleInboundStream(ctx, dn.StreamBlob, c)
			}
		}(kind, st)
	}
}

func (s *NodeSession) handleControlStream(ctx context.Context, nodeID string, leaf *x509.Certificate, st net.Conn) {
	defer st.Close()
	for {
		rawFrame, err := api.ReadFrame(st)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.logErr("control read", err)
			}
			return
		}
		var req api.Request
		if err := json.Unmarshal(rawFrame, &req); err != nil {
			_ = api.WriteFrame(st, api.Response{Error: api.ErrorText(api.CodeInvalid, api.Detail("err.detail.node.bad_request"), "bad request")})
			continue
		}
		var res api.Response
		switch string(req.Op) {
		case "node.control.hello":
			renewNeeded := leaf != nil && leaf.NotAfter.Sub(s.Module.Env.Clock.Now()) < 10*24*time.Hour
			welcome := nodemod.ControlWelcome{
				HubTimeUnix:         s.Module.Env.Clock.Now().Unix(),
				TelemetryIntervalMS: 2000,
				CertRenewNeeded:     renewNeeded,
			}
			if s.Module.SSOKeys != nil {
				welcome.SSOKeys, _ = s.Module.SSOKeys(ctx)
			}
			b, _ := json.Marshal(welcome)
			res = api.Response{ID: req.ID, OK: true, Result: b}
		case "node.control.renew":
			var p nodemod.CertRenewRequest
			if err := api.DecodeStrict(req.Params, &p); err != nil {
				res = api.Response{ID: req.ID, Error: module.APIError(err)}
			} else if out, err := s.Module.RenewNodeCert(ctx, nodeID, p.PublicKeyHex); err != nil {
				res = api.Response{ID: req.ID, Error: module.APIError(err)}
			} else {
				b, _ := json.Marshal(out)
				res = api.Response{ID: req.ID, OK: true, Result: b}
			}
		default:
			res = s.dispatch(ctx, nodeID, req)
		}
		if err := api.WriteFrame(st, res); err != nil {
			return
		}
	}
}

func (s *NodeSession) handleTelemetryStream(ctx context.Context, nodeID string, st net.Conn) {
	defer st.Close()
	for {
		raw, err := api.ReadFrame(st)
		if err != nil {
			return
		}
		if s.Module.Telemetry != nil {
			s.Module.Telemetry(ctx, nodeID, raw)
		}
	}
}

// MuxTunnel adapts a *mux.Session to nodemod.PeerTunnel.
type MuxTunnel struct {
	id   string
	sess *mux.Session
}

func (t *MuxTunnel) NodeID() string { return t.id }
func (t *MuxTunnel) OpenStream(kind dn.StreamKind) (net.Conn, error) {
	return t.sess.OpenTyped(byte(kind))
}
func (t *MuxTunnel) Close() error            { return t.sess.Close() }
func (t *MuxTunnel) Closed() <-chan struct{} { return t.sess.CloseChan() }

func (s *NodeSession) dispatch(ctx context.Context, nodeID string, req api.Request) api.Response {
	switch req.Op {
	case api.OpNodeJoin:
		if nodeID != "" {
			return api.Response{ID: req.ID, Error: api.ErrorText(api.CodeDenied, api.Detail("err.detail.node.join_bootstrap"), "join is bootstrap only")}
		}
		var p api.NodeJoinParams
		if err := api.DecodeStrict(req.Params, &p); err != nil {
			return api.Response{ID: req.ID, Error: module.APIError(err)}
		}
		out, err := s.Module.SessionCall(ctx, "bootstrap", api.OpNodeJoin, &p)
		if err != nil {
			return api.Response{ID: req.ID, Error: module.APIError(err)}
		}
		b, _ := json.Marshal(out)
		return api.Response{ID: req.ID, OK: true, Result: b}
	default:
		if nodeID == "" {
			return api.Response{ID: req.ID, Error: api.ErrorText(api.CodeDenied, api.Detail("err.detail.node.client_cert_required"), "client certificate required")}
		}
		params, err := newParams(req.Op, req.Params)
		if err != nil {
			return api.Response{ID: req.ID, Error: module.APIError(err)}
		}
		out, err := s.Module.SessionCall(ctx, nodeID, req.Op, params)
		if err != nil {
			return api.Response{ID: req.ID, Error: module.APIError(err)}
		}
		b, _ := json.Marshal(out)
		return api.Response{ID: req.ID, OK: true, Result: b}
	}
}

func newParams(op api.Op, raw json.RawMessage) (any, error) {
	switch op {
	case api.OpNodeHeartbeat:
		var p api.NodeHeartbeatParams
		return &p, api.DecodeStrict(raw, &p)
	case api.OpNodeInventoryReport:
		var p api.NodeInventoryReportParams
		return &p, api.DecodeStrict(raw, &p)
	case api.OpNodeHostCapabilitiesReport:
		var p api.NodeHostCapabilitiesReportParams
		return &p, api.DecodeStrict(raw, &p)
	case api.OpNodeDesiredGet:
		var p api.NodeDesiredGetParams
		return &p, api.DecodeStrict(raw, &p)
	case api.OpNodeDesiredAck:
		var p api.NodeDesiredAckParams
		return &p, api.DecodeStrict(raw, &p)
	case api.OpNodeWorkReport:
		var p api.NodeWorkReportParams
		return &p, api.DecodeStrict(raw, &p)
	case api.OpNodeNotifyReport:
		var p api.NodeNotifyReportParams
		return &p, api.DecodeStrict(raw, &p)
	case api.OpNodeBackupGrant:
		var p api.NodeBackupGrantParams
		return &p, api.DecodeStrict(raw, &p)
	case api.OpNodeBackupReport:
		var p api.NodeBackupReportParams
		return &p, api.DecodeStrict(raw, &p)
	default:
		return nil, api.ErrorText(api.CodeDenied, api.Detail("err.detail.node.unsupported_session_op", "op", fmt.Sprint(op)), fmt.Sprintf("unsupported session op %s", op))
	}
}

func (s *NodeSession) logErr(msg string, err error) {
	if s.Log != nil {
		s.Log.Warn("node session: "+msg, "err", err)
	}
}

func hubTLSConfig(caPEM, certPEM, keyPEM string) (*tls.Config, error) {
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, err
	}
	// Present the platform CA in the chain so enroll clients can pin its fingerprint
	// before sending a join token (PeerCertificates includes intermediates/CA).
	if block, _ := pem.Decode([]byte(caPEM)); block != nil {
		cert.Certificate = append(cert.Certificate, block.Bytes)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, fault.User(fault.Invalid, "err.detail.node.bad_ca_pem", nil, "bad ca pem")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.VerifyClientCertIfGiven, // allow bootstrap join without cert
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// DialNodeMux opens an mTLS 1.3 connection to the Hub, upgrades it to a
// yamux client session, opens the persistent StreamControl stream, and returns
// a MuxSessionPeer ready for bidirectional control and inbound Hub->Spoke streams.
func DialNodeMux(ctx context.Context, endpoint, caPEM, certPEM, keyPEM string, nextID func() string) (*MuxSessionPeer, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, fault.User(fault.Invalid, "err.detail.node.bad_ca_pem", nil, "bad ca pem")
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		RootCAs:      pool,
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		ServerName:   "AirCreach Hub",
	}
	c, err := (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return nil, err
	}
	sess, err := mux.Client(c, &mux.Config{Now: clock.System{}.Now})
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	ctrl, err := sess.OpenTyped(byte(dn.StreamControl))
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	return &MuxSessionPeer{sess: sess, ctrl: ctrl, NextID: nextID}, nil
}

// MuxSessionPeer implements nodemod.MuxPeer and nodemod.SessionPeer over a
// yamux client session (StreamControl for Spoke->Hub calls, AcceptTyped for
// Hub->Spoke StreamOpRPC/StreamSession/StreamBlob).
type MuxSessionPeer struct {
	sess   *mux.Session
	ctrl   net.Conn
	ctrlMu sync.Mutex
	NextID func() string
	Now    func() time.Time
}

func (p *MuxSessionPeer) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return clock.System{}.Now()
}

func (p *MuxSessionPeer) call(ctx context.Context, op api.Op, params, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	id := "1"
	if p.NextID != nil {
		id = p.NextID()
	}
	b, err := json.Marshal(params)
	if err != nil {
		return err
	}
	p.ctrlMu.Lock()
	defer p.ctrlMu.Unlock()

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = p.now().Add(30 * time.Second)
	}
	_ = p.ctrl.SetDeadline(deadline)
	defer func() { _ = p.ctrl.SetDeadline(time.Time{}) }()

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = p.ctrl.Close()
		case <-done:
		}
	}()
	defer close(done)

	if err := api.WriteFrame(p.ctrl, api.Request{ID: id, Op: op, Params: b}); err != nil {
		return err
	}
	raw, err := api.ReadFrame(p.ctrl)
	if err != nil {
		return err
	}
	var res api.Response
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	if res.Error != nil {
		return res.Error
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(res.Result, out)
}

func (p *MuxSessionPeer) Hello(ctx context.Context, h nodemod.ControlHello) (nodemod.ControlWelcome, error) {
	var out nodemod.ControlWelcome
	err := p.call(ctx, "node.control.hello", h, &out)
	return out, err
}

func (p *MuxSessionPeer) RenewCert(ctx context.Context, req nodemod.CertRenewRequest) (nodemod.CertRenewResponse, error) {
	var out nodemod.CertRenewResponse
	err := p.call(ctx, "node.control.renew", req, &out)
	return out, err
}

func (p *MuxSessionPeer) Heartbeat(ctx context.Context, params api.NodeHeartbeatParams) (api.NodeHeartbeatResult, error) {
	var out api.NodeHeartbeatResult
	err := p.call(ctx, api.OpNodeHeartbeat, params, &out)
	return out, err
}

func (p *MuxSessionPeer) WorkReport(ctx context.Context, params api.NodeWorkReportParams) error {
	return p.call(ctx, api.OpNodeWorkReport, params, &api.OpResult{})
}

func (p *MuxSessionPeer) DesiredAck(ctx context.Context, params api.NodeDesiredAckParams) error {
	return p.call(ctx, api.OpNodeDesiredAck, params, &api.OpResult{})
}

func (p *MuxSessionPeer) InventoryReport(ctx context.Context, params api.NodeInventoryReportParams) error {
	return p.call(ctx, api.OpNodeInventoryReport, params, &api.OpResult{})
}

func (p *MuxSessionPeer) HostCapabilitiesReport(ctx context.Context, params api.NodeHostCapabilitiesReportParams) error {
	return p.call(ctx, api.OpNodeHostCapabilitiesReport, params, &api.OpResult{})
}

func (p *MuxSessionPeer) NotifyReport(ctx context.Context, params api.NodeNotifyReportParams) (api.NodeNotifyReportResult, error) {
	var out api.NodeNotifyReportResult
	return out, p.call(ctx, api.OpNodeNotifyReport, params, &out)
}

func (p *MuxSessionPeer) BackupGrant(ctx context.Context, params api.NodeBackupGrantParams) (api.NodeBackupGrantResult, error) {
	var out api.NodeBackupGrantResult
	return out, p.call(ctx, api.OpNodeBackupGrant, params, &out)
}

func (p *MuxSessionPeer) BackupReport(ctx context.Context, params api.NodeBackupReportParams) error {
	return p.call(ctx, api.OpNodeBackupReport, params, &api.OpResult{})
}

func (p *MuxSessionPeer) OpenStream(kind dn.StreamKind) (net.Conn, error) {
	return p.sess.OpenTyped(byte(kind))
}

func (p *MuxSessionPeer) AcceptInbound(ctx context.Context, handler func(kind dn.StreamKind, st net.Conn)) error {
	go func() {
		select {
		case <-ctx.Done():
			_ = p.sess.Close()
		case <-p.sess.CloseChan():
		}
	}()
	for {
		typ, st, err := p.sess.AcceptTyped()
		if err != nil {
			return err
		}
		handler(dn.StreamKind(typ), st)
	}
}

func (p *MuxSessionPeer) Close() error {
	_ = p.ctrl.Close()
	return p.sess.Close()
}

// BootstrapJoin dials the hub without a client cert and runs node.join.
// caFingerprint is required: the SHA-256 of the platform CA DER (hub status).
// The peer certificate chain is pinned to that fingerprint before any join
// frame (and thus before the token) is sent. A mismatch aborts with no token on the wire.
func BootstrapJoin(ctx context.Context, endpoint, caFingerprint string, p api.NodeJoinParams) (api.NodeJoinResult, error) {
	cfg, err := pinHubCAConfig(caFingerprint)
	if err != nil {
		return api.NodeJoinResult{}, err
	}
	d := tls.Dialer{Config: cfg}
	c, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return api.NodeJoinResult{}, err
	}
	defer c.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(deadline)
	} else {
		_ = c.SetDeadline(clock.System{}.Now().Add(30 * time.Second))
	}
	b, err := json.Marshal(p)
	if err != nil {
		return api.NodeJoinResult{}, err
	}
	if err := api.WriteFrame(c, api.Request{ID: "join", Op: api.OpNodeJoin, Params: b}); err != nil {
		return api.NodeJoinResult{}, err
	}
	raw, err := api.ReadFrame(c)
	if err != nil {
		return api.NodeJoinResult{}, err
	}
	var res api.Response
	if err := json.Unmarshal(raw, &res); err != nil {
		return api.NodeJoinResult{}, err
	}
	if res.Error != nil {
		return api.NodeJoinResult{}, res.Error
	}
	var out api.NodeJoinResult
	if err := json.Unmarshal(res.Result, &out); err != nil {
		return api.NodeJoinResult{}, err
	}
	return out, nil
}

// pinHubCAConfig builds a TLS client config that trusts only a hub whose
// presented chain contains a certificate whose SHA-256 fingerprint equals
// expectedFP. expectedFP is mandatory; there is no insecure fallback.
//
// crypto/tls requires InsecureSkipVerify when verifying by fingerprint
// without a PEM root; VerifyPeerCertificate performs the real check and
// verifies the leaf against the pinned CA.
func pinHubCAConfig(expectedFP string) (*tls.Config, error) {
	if expectedFP == "" {
		return nil, fault.User(fault.Invalid, "err.detail.node.ca_fingerprint_required", nil, "ca fingerprint required")
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ServerName:         "AirCreach Hub",
		InsecureSkipVerify: true, // pin hook only; VerifyPeerCertificate enforces expectedFP
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fault.User(fault.Invalid, "err.detail.node.hub_no_certificate", nil, "hub presented no certificate")
			}
			var pinned *x509.Certificate
			for _, der := range rawCerts {
				if sha256hex.Sum(der) != expectedFP {
					continue
				}
				c, err := x509.ParseCertificate(der)
				if err != nil {
					return err
				}
				pinned = c
				break
			}
			if pinned == nil {
				return fault.User(fault.Denied, "err.detail.node.hub_ca_fingerprint_mismatch", nil, "hub CA fingerprint mismatch")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			if sha256hex.Sum(rawCerts[0]) == expectedFP {
				return nil
			}
			roots := x509.NewCertPool()
			roots.AddCert(pinned)
			inter := x509.NewCertPool()
			for _, der := range rawCerts[1:] {
				if sha256hex.Sum(der) == expectedFP {
					continue
				}
				c, err := x509.ParseCertificate(der)
				if err != nil {
					return err
				}
				inter.AddCert(c)
			}
			_, err = leaf.Verify(x509.VerifyOptions{
				DNSName:       "AirCreach Hub",
				Roots:         roots,
				Intermediates: inter,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			return err
		},
	}, nil
}

// ParseNodeCN extracts node id from a client cert CN "node:<id>".
func ParseNodeCN(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	cn := cert.Subject.CommonName
	if strings.HasPrefix(cn, "node:") {
		return strings.TrimPrefix(cn, "node:")
	}
	return ""
}

// PEMCertificate parses the first certificate in pemBytes.
func PEMCertificate(pemBytes string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(pemBytes))
	if block == nil {
		return nil, fault.User(fault.Invalid, "err.detail.node.bad_pem", nil, "bad pem")
	}
	return x509.ParseCertificate(block.Bytes)
}
