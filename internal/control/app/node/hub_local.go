package node

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
)

var (
	localOSOnce sync.Once
	localOSVal  string
)

// ParseOSRelease extracts a clean human-readable OS distribution and version
// (for example "Ubuntu 24.04", "Debian 12", "Alpine 3.20", "Rocky Linux 9.4")
// from /etc/os-release content. Returns empty string when nothing usable is found.
func ParseOSRelease(raw string) string {
	var name, versionID, pretty, id string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		v = strings.TrimSpace(v)
		switch k {
		case "NAME":
			name = v
		case "VERSION_ID":
			versionID = v
		case "PRETTY_NAME":
			pretty = v
		case "ID":
			id = v
		}
	}
	if name != "" {
		clean := strings.TrimSpace(strings.TrimSuffix(name, " GNU/Linux"))
		if clean == "" {
			clean = name
		}
		if versionID != "" && !strings.Contains(clean, versionID) {
			return clean + " " + versionID
		}
		return clean
	}
	if pretty != "" {
		return pretty
	}
	if id != "" {
		if versionID != "" {
			return id + " " + versionID
		}
		return id
	}
	return ""
}

func detectLocalOS() string {
	localOSOnce.Do(func() {
		if raw, err := os.ReadFile("/etc/os-release"); err == nil {
			if parsed := ParseOSRelease(string(raw)); parsed != "" {
				localOSVal = parsed
				return
			}
		}
		localOSVal = runtime.GOOS
	})
	return localOSVal
}

func defaultLocalHostname() string {
	if host, err := os.Hostname(); err == nil {
		if trimmed := strings.TrimSpace(host); trimmed != "" {
			return trimmed
		}
	}
	return dn.LocalNodeID
}

func resolveLocalName(customName string) string {
	if trimmed := strings.TrimSpace(customName); trimmed != "" {
		return trimmed
	}
	return defaultLocalHostname()
}

func isSystemLabelKey(k string) bool {
	return k == "role" || k == "os" || k == "arch"
}

func extractUserLabels(labels map[string]string) map[string]string {
	out := make(map[string]string, len(labels))
	for k, v := range labels {
		if isSystemLabelKey(k) {
			continue
		}
		out[k] = v
	}
	return out
}

func mergeLocalLabels(userLabels map[string]string, role string) map[string]string {
	out := extractUserLabels(userLabels)
	out["role"] = role
	out["os"] = detectLocalOS()
	out["arch"] = runtime.GOARCH
	return out
}

func (m *Module) localJoinedAt(st dn.HubState, now int64) int64 {
	if st.LocalJoinedAt > 0 {
		return st.LocalJoinedAt
	}
	if st.UpdatedAt > 0 {
		return st.UpdatedAt
	}
	return m.localStartAt(now)
}

// localNodeView is the single authoritative builder for the local host's
// NodeInfo + InventoryJSON when Hub is off (standalone or spoke mode).
// Used by both node.list and node.show("local").
func (m *Module) localNodeView(ctx context.Context, st dn.HubState, now int64) (api.NodeInfo, string) {
	role := "standalone"
	if spokeEnrolled(st) {
		role = "spoke"
	}
	var inv string
	var invAsOf int64
	if raw, err := m.encodeInventoryJSON(ctx); err == nil && raw != "" {
		inv = raw
		invAsOf = now
	}
	caps := []api.HostCapability{}
	var capsAsOf int64
	capsStale := false
	if snap, err := m.liveHostCapabilities(ctx); err != nil {
		// Observation failed or unwired: empty list must not look like a fresh probe.
		capsStale = true
	} else {
		caps = make([]api.HostCapability, 0, len(snap.Capabilities))
		for _, c := range snap.Capabilities {
			caps = append(caps, toAPIHostCapability(c))
		}
		capsAsOf = now
	}
	return api.NodeInfo{
		ID:                    dn.LocalNodeID,
		Name:                  resolveLocalName(st.LocalName),
		Labels:                mergeLocalLabels(st.LocalLabels, role),
		Status:                string(dn.StatusOnline),
		JoinedAt:              m.localJoinedAt(st, now),
		LastSeen:              now,
		InventoryAsOf:         invAsOf,
		InventoryStale:        false,
		HostCapabilities:      caps,
		HostCapabilitiesAsOf:  capsAsOf,
		HostCapabilitiesStale: capsStale,
	}, inv
}

// ensureLocalHubNode registers this control host as a directory node when Hub
// is enabled. The node_id is stable across re-enable as long as HubState keeps it.
// Cert material is issued for directory display; work for this node runs
// in-process (SpokeLoop.localSessionOnce), not via mTLS loopback.
func (m *Module) ensureLocalHubNode(r Repo, st *dn.HubState, now int64) error {
	if st.NodeID == "" {
		st.NodeID = m.Env.IDs.New()
	}
	if st.LocalJoinedAt == 0 {
		st.LocalJoinedAt = m.localJoinedAt(*st, now)
	}
	id := st.NodeID
	name := resolveLocalName(st.LocalName)
	n, ok, err := r.NodeGet(id)
	if err != nil {
		return err
	}
	if ok {
		dn.HeartbeatAdvance(&n, now, st.OfflineSec)
		if n.Name == "" {
			n.Name = name
		}
		n.Labels = mergeLocalLabels(n.Labels, "hub")
		if n.JoinedAt == 0 {
			n.JoinedAt = st.LocalJoinedAt
		}
		return r.NodePut(n)
	}
	if existing, exists, err := r.NodeByName(name); err != nil {
		return err
	} else if exists && existing.ID != id {
		return fault.User(fault.Conflict, "err.detail.node.exists", map[string]string{"kind": "node", "name": fmt.Sprint(name)}, "node name %s already exists", name)
	}
	privRaw, caPEM, haveKey, err := m.platformKeyGet(r)
	if err != nil {
		return err
	}
	if !haveKey {
		return fault.User(fault.Internal, "err.detail.node.hub_signing_key_missing", nil, "hub signing key missing")
	}
	pub, priv, err := platsign.Generate(m.rand())
	if err != nil {
		return err
	}
	pubHex := hex.EncodeToString(pub)
	nodeCert, certFP, err := issueNodeCert(m.rand(), ed25519.PrivateKey(privRaw), caPEM, id, pubHex, now)
	if err != nil {
		return fault.User(fault.Internal, "err.detail.node.issue_hub_local_cert", nil, "issue hub local cert: %s", err.Error())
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
		ID: id, Name: name, Labels: mergeLocalLabels(st.LocalLabels, "hub"),
		Status: dn.StatusOnline, CertFP: certFP, PublicKey: pubHex,
		JoinedAt: st.LocalJoinedAt, LastSeen: now, OfflineAfter: now + int64(off),
	}
	return r.NodePut(n)
}

// spokeEnrolled reports whether this host is joined to a remote hub as a spoke.
func spokeEnrolled(st dn.HubState) bool {
	return st.Mode != dn.HubOn && st.NodeID != "" && st.NodeCertPEM != "" && st.NodeKeyPEM != "" && st.HubEndpoint != ""
}

// NodeDisplayName resolves nodeID ("", "local", or a directory UUID) to its
// human-readable host name, falling back to nodeID when lookup fails.
func (m *Module) NodeDisplayName(ctx context.Context, nodeID string) string {
	var name string
	_ = m.Store.Read(ctx, func(r Repo) error {
		st, err := m.hubGet(r)
		if err != nil {
			return err
		}
		if nodeID == "" || nodeID == dn.LocalNodeID {
			if st.Mode == dn.HubOn && st.NodeID != "" {
				if n, ok, err := r.NodeGet(st.NodeID); err == nil && ok && n.Name != "" {
					name = n.Name
					return nil
				}
			}
			name = resolveLocalName(st.LocalName)
			return nil
		}
		if n, ok, err := r.NodeGet(nodeID); err == nil && ok && n.Name != "" {
			name = n.Name
		}
		return nil
	})
	if name != "" {
		return name
	}
	return nodeID
}

// RequireKnownNode rejects a node id that names neither this host nor a
// directory node. The "local" alias (and the empty id) always denotes this
// host; the Hub's own directory id and enrolled nodes must exist in the
// directory, and a revoked node is refused.
func (m *Module) RequireKnownNode(ctx context.Context, nodeID string) error {
	if nodeID == "" || nodeID == dn.LocalNodeID {
		return nil
	}
	return m.Store.Read(ctx, func(r Repo) error {
		n, ok, err := r.NodeGet(nodeID)
		if err != nil {
			return err
		}
		if !ok {
			return fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "node", "name": fmt.Sprint(nodeID)}, "node %s not found", nodeID)
		}
		if n.Status == dn.StatusRevoked {
			return fault.User(fault.Denied, "err.detail.node.revoked", nil, "node revoked")
		}
		return nil
	})
}

// LocalTelemetryTarget returns the node_id under which the local control-plane
// host should record telemetry and whether the local lane is active:
//   - HubOn:  (st.NodeID, true) — local host is the Hub's directory node
//   - Spoke:  ("", false)       — remote spoke pushes telemetry via SpokeLoop
//   - HubOff: ("local", true)   — standalone control-plane host
func (m *Module) LocalTelemetryTarget(ctx context.Context) (nodeID string, active bool, err error) {
	var st dn.HubState
	if err := m.Store.Read(ctx, func(r Repo) error {
		var e error
		st, e = m.hubGet(r)
		return e
	}); err != nil {
		return "", false, err
	}
	if st.Mode == dn.HubOn {
		if st.NodeID == "" {
			return "", false, nil
		}
		return st.NodeID, true, nil
	}
	if spokeEnrolled(st) {
		return "", false, nil
	}
	return dn.LocalNodeID, true, nil
}
