package node

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"

	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
)

// ensureLocalHubNode registers this control host as a directory node when Hub
// is enabled. The node_id is stable across re-enable as long as HubState keeps it.
// Cert material is issued for directory display; work for this node runs
// in-process (SpokeLoop.localSessionOnce), not via mTLS loopback.
func (m *Module) ensureLocalHubNode(r Repo, st *dn.HubState, now int64) error {
	if st.NodeID == "" {
		st.NodeID = m.Env.IDs.New()
	}
	id := st.NodeID
	n, ok, err := r.NodeGet(id)
	if err != nil {
		return err
	}
	if ok {
		dn.HeartbeatAdvance(&n, now, st.OfflineSec)
		if n.Name == "" {
			n.Name = dn.LocalHubNodeName
		}
		if n.Labels == nil {
			n.Labels = map[string]string{"role": "hub"}
		}
		return r.NodePut(n)
	}
	if existing, exists, err := r.NodeByName(dn.LocalHubNodeName); err != nil {
		return err
	} else if exists && existing.ID != id {
		return fault.New(fault.Conflict, "node name %s already exists", dn.LocalHubNodeName)
	}
	privRaw, caPEM, haveKey, err := m.platformKeyGet(r)
	if err != nil {
		return err
	}
	if !haveKey {
		return fault.New(fault.Internal, "hub signing key missing")
	}
	pub, priv, err := platsign.Generate(m.rand())
	if err != nil {
		return err
	}
	pubHex := hex.EncodeToString(pub)
	nodeCert, certFP, err := issueNodeCert(m.rand(), ed25519.PrivateKey(privRaw), caPEM, id, pubHex, now)
	if err != nil {
		return fault.New(fault.Internal, "issue hub local cert: %s", err.Error())
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(ed25519.PrivateKey(priv))
	if err != nil {
		return err
	}
	st.NodeCertPEM = nodeCert
	st.NodeKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	off := st.OfflineSec
	if off <= 0 {
		off = dn.DefaultOfflineSec
	}
	n = dn.Node{
		ID: id, Name: dn.LocalHubNodeName, Labels: map[string]string{"role": "hub"},
		Status: dn.StatusOnline, CertFP: certFP, PublicKey: pubHex,
		JoinedAt: now, LastSeen: now, OfflineAfter: now + int64(off),
		Capabilities: []string{},
	}
	return r.NodePut(n)
}

// spokeEnrolled reports whether this host is joined to a remote hub as a spoke.
func spokeEnrolled(st dn.HubState) bool {
	return st.Mode != dn.HubOn && st.NodeID != "" && st.NodeCertPEM != "" && st.NodeKeyPEM != "" && st.HubEndpoint != ""
}
