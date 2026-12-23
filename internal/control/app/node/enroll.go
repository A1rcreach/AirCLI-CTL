package node

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
)

func issueHubServerCert(rnd interface{ Read([]byte) (int, error) }, caPriv ed25519.PrivateKey, caPEM string, now int64) (certPEM, keyPEM string, err error) {
	block, _ := pem.Decode([]byte(caPEM))
	if block == nil {
		return "", "", fault.User(fault.Internal, "err.detail.node.bad_ca_pem", nil, "bad ca pem")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", err
	}
	pub, priv, err := platsign.Generate(rnd)
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "AirCreach Hub"},
		DNSNames:     []string{"AirCreach Hub", "localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:    time.Unix(now-60, 0),
		NotAfter:     time.Unix(now, 0).Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rnd, tmpl, caCert, ed25519.PublicKey(pub), caPriv)
	if err != nil {
		return "", "", err
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyDER, err := x509.MarshalPKCS8PrivateKey(ed25519.PrivateKey(priv))
	if err != nil {
		return "", "", err
	}
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM, nil
}

// EnrollDialer joins a hub over the node-session bootstrap (no client cert yet).
// caFingerprint is mandatory and checked before the join token is sent.
type EnrollDialer func(ctx context.Context, hubEndpoint, caFingerprint string, p api.NodeJoinParams) (api.NodeJoinResult, error)

// enroll stores spoke credentials locally after a successful remote join.
// The hub endpoint kept locally is always the administrator-supplied address
// that was fingerprint-checked; a HubEndpoint returned by join is ignored for
// reconnect so the node never switches to an unchecked address.
func (m *Module) enroll(c module.TypedCall[api.NodeEnrollParams]) (any, error) {
	p := c.Params
	if p.HubEndpoint == "" || p.Token == "" || p.Name == "" || p.CAFingerprint == "" {
		return nil, fault.User(fault.Invalid, "err.detail.node.hub_endpoint_ca_fingerprint_token_name", nil, "hub_endpoint, ca_fingerprint, token and name required")
	}
	if m.EnrollDial == nil {
		return nil, fault.User(fault.Internal, "err.detail.node.enroll_dialer_not_configured", nil, "enroll dialer not configured")
	}
	if err := m.Store.Read(c.Ctx, func(r Repo) error {
		st, err := m.hubGet(r)
		if err != nil {
			return err
		}
		if st.Mode == dn.HubOn {
			return fault.User(fault.Conflict, "err.detail.node.local_hub_enabled_disable_hub_enrolling", nil, "local hub is enabled; disable hub before enrolling to a remote hub")
		}
		return nil
	}); err != nil {
		return nil, err
	}
	pub, priv, err := platsign.Generate(m.rand())
	if err != nil {
		return nil, err
	}
	join, err := m.EnrollDial(c.Ctx, p.HubEndpoint, p.CAFingerprint, api.NodeJoinParams{
		Token: p.Token, Name: p.Name, PublicKey: hex.EncodeToString(pub), Labels: p.Labels,
	})
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(ed25519.PrivateKey(priv))
	if err != nil {
		return nil, err
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	now := m.now()
	hubEndpoint := p.HubEndpoint // never switch to an unchecked address from join
	err = m.Store.Write(c.Ctx, func(r Repo) error {
		st, err := m.hubGet(r)
		if err != nil {
			return err
		}
		st.NodeID = join.NodeID
		st.HubEndpoint = hubEndpoint
		st.CACertPEM = join.CACertPEM
		st.NodeCertPEM = join.NodeCertPEM
		st.NodeKeyPEM = keyPEM
		st.HeartbeatSec = join.HeartbeatSec
		st.OfflineSec = join.OfflineSec
		st.UpdatedAt = now
		return m.hubPut(r, st)
	})
	if err != nil {
		return nil, err
	}
	m.notifyLocalTelemetryChange(c.Ctx, dn.LocalNodeID, "")
	return api.NodeEnrollResult{NodeID: join.NodeID, HubEndpoint: hubEndpoint, HeartbeatSec: join.HeartbeatSec, OfflineSec: join.OfflineSec}, nil
}
