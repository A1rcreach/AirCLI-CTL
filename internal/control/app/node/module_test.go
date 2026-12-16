package node_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"sync"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/platsign"
)

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

func TestHubJoinDesired(t *testing.T) {
	clk := fixedClock{t: time.Unix(1_700_000_000, 0)}
	idgen := ids.Random{Clock: clk}
	store := newMem()
	mod := &nodemod.Module{Env: module.Env{Clock: clk, IDs: idgen}, Store: store}

	call := func(op api.Op, user string, params any) (any, error) {
		var h module.Handler
		for _, d := range mod.Ops() {
			if d.Op == op {
				h = d.Handler
				break
			}
		}
		if h == nil {
			t.Fatalf("no handler %s", op)
		}
		return h(&module.Call{Ctx: context.Background(), Caller: module.Caller{User: user}, Params: params})
	}

	if _, err := call(api.OpNodeHubEnable, "admin", &api.NodeHubEnableParams{}); err != nil {
		t.Fatal(err)
	}
	st, err := call(api.OpNodeHubStatus, "admin", &api.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	if st.(api.NodeHubStatusResult).Mode != "on" {
		t.Fatalf("mode %v", st)
	}

	tokRes, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "once", Label: "edge"})
	if err != nil {
		t.Fatal(err)
	}
	secret := tokRes.(api.NodeTokenCreateResult).Token

	pub, _, err := ed25519.GenerateKey(idReader{idgen})
	if err != nil {
		t.Fatal(err)
	}
	joinRes, err := call(api.OpNodeJoin, "", &api.NodeJoinParams{Token: secret, Name: "edge-1", PublicKey: hex.EncodeToString(pub), Labels: map[string]string{"role": "edge"}})
	if err != nil {
		t.Fatal(err)
	}
	nodeID := joinRes.(api.NodeJoinResult).NodeID
	if nodeID == "" || joinRes.(api.NodeJoinResult).NodeCertPEM == "" {
		t.Fatalf("join result %+v", joinRes)
	}

	if _, err := call(api.OpNodeHeartbeat, "", &api.NodeHeartbeatParams{NodeID: nodeID, Capabilities: []string{"systemd"}}); err != nil {
		t.Fatal(err)
	}
	list, err := call(api.OpNodeList, "admin", &api.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	nodes := list.(api.NodeListResult).Nodes
	var edge *api.NodeInfo
	for i := range nodes {
		if nodes[i].ID == nodeID {
			edge = &nodes[i]
			break
		}
	}
	if edge == nil || edge.Status != "online" || len(nodes) < 2 {
		t.Fatalf("nodes %+v (want hub localhost + edge online)", nodes)
	}

	sub, err := call(api.OpNodeDesiredSubmit, "admin", &api.NodeDesiredSubmitParams{NodeID: nodeID, IntentsJSON: "[]"})
	if err != nil {
		t.Fatal(err)
	}
	env := sub.(api.NodeDesiredSubmitResult).Envelope
	if env.Generation != 1 || env.Signature == "" {
		t.Fatalf("envelope %+v", env)
	}
	priv, _, ok, err := store.repo.PlatformKeyGet()
	if err != nil || !ok {
		t.Fatal(err, ok)
	}
	pubKey, err := platsign.PublicFromPrivate(ed25519.PrivateKey(priv))
	if err != nil {
		t.Fatal(err)
	}
	de := dn.DesiredEnvelope{NodeID: env.NodeID, Generation: env.Generation, IssuedAt: env.IssuedAt, ExpiresAt: env.ExpiresAt, IntentsJSON: env.IntentsJSON, Signature: env.Signature}
	if err := platsign.Verify(pubKey, dn.CanonicalUnsigned(de), env.Signature); err != nil {
		t.Fatal(err)
	}

	got, err := call(api.OpNodeDesiredGet, "", &api.NodeDesiredGetParams{NodeID: nodeID})
	if err != nil {
		t.Fatal(err)
	}
	if !got.(api.NodeDesiredGetResult).Present {
		t.Fatal("expected present")
	}
	if _, err := call(api.OpNodeDesiredAck, "", &api.NodeDesiredAckParams{NodeID: nodeID, Generation: 1, OK: true}); err != nil {
		t.Fatal(err)
	}

	sync, err := call(api.OpNodeSyncCreate, "admin", &api.NodeSyncCreateParams{
		Targets: []string{nodeID},
		Objects: []api.NodeSyncObjectRef{{Kind: "role_template", Name: "member"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if sync.(api.NodeSyncCreateResult).Job.Phase != "prepared" {
		t.Fatalf("sync %+v", sync)
	}

	tok2, err := call(api.OpNodeTokenCreate, "admin", &api.NodeTokenCreateParams{Kind: "once"})
	if err != nil {
		t.Fatal(err)
	}
	pub2, _, _ := ed25519.GenerateKey(idReader{idgen})
	join2, err := call(api.OpNodeJoin, "", &api.NodeJoinParams{Token: tok2.(api.NodeTokenCreateResult).Token, Name: "edge-2", PublicKey: hex.EncodeToString(pub2)})
	if err != nil {
		t.Fatal(err)
	}
	target := join2.(api.NodeJoinResult).NodeID
	if _, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: nodeID, TargetNodeID: target, ServiceName: "web", Archive: "web-1.tgz",
		ContentSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}); err == nil {
		t.Fatal("expected restore without remaps to fail")
	}
	rest, err := call(api.OpNodeRestoreCreate, "admin", &api.NodeRestoreCreateParams{
		SourceNodeID: nodeID, TargetNodeID: target, ServiceName: "web", Archive: "web-1.tgz",
		ContentSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Remaps: []api.NodeRestoreRemap{{RunAsUser: "app", RunAsGroup: "app"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rest.(api.NodeRestoreCreateResult).Job.Phase != "prepared" {
		t.Fatalf("restore %+v", rest)
	}
}

type idReader struct{ ids ids.IDs }

func (r idReader) Read(p []byte) (int, error) {
	b := r.ids.Secret(len(p))
	copy(p, b)
	return len(p), nil
}

type mem struct {
	mu   sync.Mutex
	repo *memRepo
}

func newMem() *mem {
	return &mem{repo: &memRepo{hub: dn.HubState{Mode: dn.HubOff, HeartbeatSec: dn.DefaultHeartbeatSec, OfflineSec: dn.DefaultOfflineSec}, nodes: map[string]dn.Node{}, tokens: map[string]dn.JoinToken{}, desired: map[string]dn.DesiredEnvelope{}, syncs: map[string]dn.SyncJob{}, restores: map[string]dn.RestoreJob{}, chunks: map[string]map[int][]byte{}, chunkTot: map[string]int{}, pending: map[string]dn.PendingRestoreConfirm{}}}
}

func (m *mem) Read(ctx context.Context, fn func(port.NodeRepo) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return fn(m.repo)
}
func (m *mem) Write(ctx context.Context, fn func(port.NodeRepo) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return fn(m.repo)
}

type memRepo struct {
	hub      dn.HubState
	priv     []byte
	ca       string
	nodes    map[string]dn.Node
	tokens   map[string]dn.JoinToken
	desired  map[string]dn.DesiredEnvelope
	syncs    map[string]dn.SyncJob
	restores map[string]dn.RestoreJob
	chunks   map[string]map[int][]byte
	chunkTot map[string]int
	pending  map[string]dn.PendingRestoreConfirm
}

func (r *memRepo) HubGet() (dn.HubState, error) { return r.hub, nil }
func (r *memRepo) HubPut(s dn.HubState) error   { r.hub = s; return nil }
func (r *memRepo) NodeGet(id string) (dn.Node, bool, error) {
	n, ok := r.nodes[id]
	return n, ok, nil
}
func (r *memRepo) NodeByName(name string) (dn.Node, bool, error) {
	for _, n := range r.nodes {
		if n.Name == name {
			return n, true, nil
		}
	}
	return dn.Node{}, false, nil
}
func (r *memRepo) NodePut(n dn.Node) error { r.nodes[n.ID] = n; return nil }
func (r *memRepo) NodeDelete(id string) error {
	delete(r.nodes, id)
	return nil
}
func (r *memRepo) NodeList() ([]dn.Node, error) {
	out := make([]dn.Node, 0, len(r.nodes))
	for _, n := range r.nodes {
		out = append(out, n)
	}
	return out, nil
}
func (r *memRepo) TokenGet(id string) (dn.JoinToken, bool, error) {
	t, ok := r.tokens[id]
	return t, ok, nil
}
func (r *memRepo) TokenByHash(hash string) (dn.JoinToken, bool, error) {
	for _, t := range r.tokens {
		if t.Hash == hash {
			return t, true, nil
		}
	}
	return dn.JoinToken{}, false, nil
}
func (r *memRepo) TokenPut(t dn.JoinToken) error { r.tokens[t.ID] = t; return nil }
func (r *memRepo) TokenList() ([]dn.JoinToken, error) {
	out := make([]dn.JoinToken, 0, len(r.tokens))
	for _, t := range r.tokens {
		out = append(out, t)
	}
	return out, nil
}
func (r *memRepo) DesiredGet(nodeID string) (dn.DesiredEnvelope, bool, error) {
	e, ok := r.desired[nodeID]
	return e, ok, nil
}
func (r *memRepo) DesiredPut(e dn.DesiredEnvelope) error { r.desired[e.NodeID] = e; return nil }
func (r *memRepo) DesiredDelete(nodeID string) error {
	delete(r.desired, nodeID)
	return nil
}
func (r *memRepo) SyncGet(id string) (dn.SyncJob, bool, error) {
	j, ok := r.syncs[id]
	return j, ok, nil
}
func (r *memRepo) SyncPut(j dn.SyncJob) error { r.syncs[j.ID] = j; return nil }
func (r *memRepo) SyncList() ([]dn.SyncJob, error) {
	out := make([]dn.SyncJob, 0, len(r.syncs))
	for _, j := range r.syncs {
		out = append(out, j)
	}
	return out, nil
}
func (r *memRepo) RestoreGet(id string) (dn.RestoreJob, bool, error) {
	j, ok := r.restores[id]
	return j, ok, nil
}
func (r *memRepo) RestorePut(j dn.RestoreJob) error { r.restores[j.ID] = j; return nil }
func (r *memRepo) RestoreList() ([]dn.RestoreJob, error) {
	out := make([]dn.RestoreJob, 0, len(r.restores))
	for _, j := range r.restores {
		out = append(out, j)
	}
	return out, nil
}
func (r *memRepo) PlatformKeyGet() ([]byte, string, bool, error) {
	if len(r.priv) == 0 {
		return nil, "", false, nil
	}
	return append([]byte(nil), r.priv...), r.ca, true, nil
}
func (r *memRepo) PlatformKeyPut(priv []byte, caPEM string) error {
	r.priv = append([]byte(nil), priv...)
	r.ca = caPEM
	return nil
}

func (r *memRepo) PutRestoreChunk(jobID string, index, total int, data []byte) error {
	if r.chunks[jobID] == nil {
		r.chunks[jobID] = map[int][]byte{}
	}
	r.chunks[jobID][index] = append([]byte(nil), data...)
	r.chunkTot[jobID] = total
	return nil
}
func (r *memRepo) RestoreChunks(jobID string) (int, [][]byte, error) {
	total := r.chunkTot[jobID]
	if total == 0 {
		return 0, nil, nil
	}
	parts := make([][]byte, total)
	for i := 0; i < total; i++ {
		b, ok := r.chunks[jobID][i]
		if !ok {
			return total, nil, nil
		}
		parts[i] = b
	}
	return total, parts, nil
}
func (r *memRepo) DeleteRestoreChunks(jobID string) error {
	delete(r.chunks, jobID)
	delete(r.chunkTot, jobID)
	return nil
}
func (r *memRepo) PendingConfirmPut(c dn.PendingRestoreConfirm) error {
	if r.pending == nil {
		r.pending = map[string]dn.PendingRestoreConfirm{}
	}
	r.pending[c.JobID] = c
	return nil
}

func (r *memRepo) PendingConfirmList() ([]dn.PendingRestoreConfirm, error) {
	out := make([]dn.PendingRestoreConfirm, 0, len(r.pending))
	for _, c := range r.pending {
		out = append(out, c)
	}
	return out, nil
}

func (r *memRepo) PendingConfirmDelete(jobID string) error {
	delete(r.pending, jobID)
	return nil
}
