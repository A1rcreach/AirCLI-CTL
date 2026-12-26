package node

import (
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
)

func toInfo(n dn.Node, now int64) api.NodeInfo {
	stale := n.InventoryAsOf == 0 || now-n.InventoryAsOf > 300
	caps, capsAsOf, capsStale := hostCapabilitiesFromNode(n, now)
	return api.NodeInfo{
		ID: n.ID, Name: n.Name, Labels: n.Labels, Status: string(n.Status), CertFP: n.CertFP,
		JoinedAt: n.JoinedAt, LastSeen: n.LastSeen, AppliedGen: n.AppliedGen, PendingGen: n.PendingGen,
		InventoryAsOf: n.InventoryAsOf, InventoryStale: stale,
		HostCapabilities: caps, HostCapabilitiesAsOf: capsAsOf, HostCapabilitiesStale: capsStale,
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
		return "", "", fault.User(fault.Invalid, "err.detail.node.bad_ca_pem", nil, "bad ca pem")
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
			return nil, fault.User(fault.Invalid, "err.detail.node.not_ed25519", nil, "not ed25519")
		}
		return ed, nil
	}
	raw, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fault.User(fault.Invalid, "err.detail.node.bad_ed25519_length", nil, "bad ed25519 length")
	}
	return ed25519.PublicKey(raw), nil
}
