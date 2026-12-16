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
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
)

// NodeSession is the hub listener for node mTLS sessions (and bootstrap join).
type NodeSession struct {
	Module *nodemod.Module
	Log    *slog.Logger
	// LoadMaterial returns current hub server cert/key/CA PEMs.
	LoadMaterial func(ctx context.Context) (caPEM, certPEM, keyPEM string, err error)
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
	_ = raw.SetDeadline(time.Now().Add(60 * time.Second))
	caPEM, certPEM, keyPEM, err := s.LoadMaterial(ctx)
	if err != nil {
		s.logErr("load material", err)
		return
	}
	tlsCfg, err := hubTLSConfig(caPEM, certPEM, keyPEM)
	if err != nil {
		s.logErr("tls config", err)
		return
	}
	tc := tls.Server(raw, tlsCfg)
	if err := tc.Handshake(); err != nil {
		s.logErr("handshake", err)
		return
	}
	nodeID := ""
	if st := tc.ConnectionState(); len(st.PeerCertificates) > 0 {
		cn := st.PeerCertificates[0].Subject.CommonName
		if strings.HasPrefix(cn, "node:") {
			nodeID = strings.TrimPrefix(cn, "node:")
		}
	}
	for {
		_ = tc.SetDeadline(time.Now().Add(120 * time.Second))
		rawFrame, err := api.ReadFrame(tc)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.logErr("read", err)
			}
			return
		}
		var req api.Request
		if err := json.Unmarshal(rawFrame, &req); err != nil {
			_ = api.WriteFrame(tc, api.Response{Error: api.Errorf(api.CodeInvalid, "bad request")})
			continue
		}
		res := s.dispatch(ctx, nodeID, req)
		if err := api.WriteFrame(tc, res); err != nil {
			return
		}
		// Bootstrap join has no client cert; after join the client reconnects with mTLS.
		if req.Op == api.OpNodeJoin && nodeID == "" {
			return
		}
	}
}

func (s *NodeSession) dispatch(ctx context.Context, nodeID string, req api.Request) api.Response {
	switch req.Op {
	case api.OpNodeJoin:
		if nodeID != "" {
			return api.Response{ID: req.ID, Error: api.Errorf(api.CodeDenied, "join is bootstrap only")}
		}
		var p api.NodeJoinParams
		if err := api.DecodeStrict(req.Params, &p); err != nil {
			return api.Response{ID: req.ID, Error: api.AsError(err)}
		}
		out, err := s.Module.SessionCall(ctx, "bootstrap", api.OpNodeJoin, &p)
		if err != nil {
			return api.Response{ID: req.ID, Error: api.AsError(err)}
		}
		b, _ := json.Marshal(out)
		return api.Response{ID: req.ID, OK: true, Result: b}
	default:
		if nodeID == "" {
			return api.Response{ID: req.ID, Error: api.Errorf(api.CodeDenied, "client certificate required")}
		}
		params, err := newParams(req.Op, req.Params)
		if err != nil {
			return api.Response{ID: req.ID, Error: api.AsError(err)}
		}
		out, err := s.Module.SessionCall(ctx, nodeID, req.Op, params)
		if err != nil {
			return api.Response{ID: req.ID, Error: api.AsError(err)}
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
	case api.OpNodeDesiredGet:
		var p api.NodeDesiredGetParams
		return &p, api.DecodeStrict(raw, &p)
	case api.OpNodeDesiredAck:
		var p api.NodeDesiredAckParams
		return &p, api.DecodeStrict(raw, &p)
	case api.OpNodeWorkReport:
		var p api.NodeWorkReportParams
		return &p, api.DecodeStrict(raw, &p)
	default:
		return nil, api.Errorf(api.CodeDenied, "unsupported session op %s", op)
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
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, fmt.Errorf("bad ca pem")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.VerifyClientCertIfGiven, // allow bootstrap join without cert
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// DialNodeSession opens an mTLS (or bootstrap) connection to a hub.
func DialNodeSession(ctx context.Context, endpoint, caPEM, certPEM, keyPEM string) (net.Conn, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, fmt.Errorf("bad ca pem")
	}
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13, ServerName: "AirCreach Hub"}
	if certPEM != "" && keyPEM != "" {
		cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	d := tls.Dialer{Config: cfg}
	var dialer net.Dialer
	c, err := d.DialContext(ctx, "tcp", endpoint)
	_ = dialer
	return c, err
}

// TLSSessionPeer implements nodemod.SessionPeer over framed TLS.
type TLSSessionPeer struct {
	Conn   net.Conn
	NodeID string
	NextID func() string
}

func (p *TLSSessionPeer) call(ctx context.Context, op api.Op, params, out any) error {
	_ = ctx
	id := "1"
	if p.NextID != nil {
		id = p.NextID()
	}
	b, err := json.Marshal(params)
	if err != nil {
		return err
	}
	if err := api.WriteFrame(p.Conn, api.Request{ID: id, Op: op, Params: b}); err != nil {
		return err
	}
	raw, err := api.ReadFrame(p.Conn)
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

func (p *TLSSessionPeer) Heartbeat(ctx context.Context, params api.NodeHeartbeatParams) (api.NodeHeartbeatResult, error) {
	var out api.NodeHeartbeatResult
	err := p.call(ctx, api.OpNodeHeartbeat, params, &out)
	return out, err
}

func (p *TLSSessionPeer) WorkReport(ctx context.Context, params api.NodeWorkReportParams) error {
	return p.call(ctx, api.OpNodeWorkReport, params, &api.OpResult{})
}

func (p *TLSSessionPeer) DesiredAck(ctx context.Context, params api.NodeDesiredAckParams) error {
	return p.call(ctx, api.OpNodeDesiredAck, params, &api.OpResult{})
}

func (p *TLSSessionPeer) Close() error { return p.Conn.Close() }

// BootstrapJoin dials the hub without a client cert and runs node.join.
func BootstrapJoin(ctx context.Context, endpoint string, p api.NodeJoinParams) (api.NodeJoinResult, error) {
	// For bootstrap we still need to trust the hub: caller must pass CA after first contact,
	// or use InsecureSkipVerify only when CA unknown — we require CA via a separate first step.
	// Here endpoint is host:port; CA is not yet known. Use a temporary insecure dial only for join
	// when ca is empty — rejected: require dial with SkipVerify for join bootstrap then pin CA.
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: nil}
	d := tls.Dialer{Config: cfg}
	c, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return api.NodeJoinResult{}, err
	}
	defer c.Close()
	b, _ := json.Marshal(p)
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
		return nil, fmt.Errorf("bad pem")
	}
	return x509.ParseCertificate(block.Bytes)
}
