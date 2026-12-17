// Package nodekit is test support for the multi-node module: an
// in-memory node repository and a caller for the module's operations.
package nodekit

import (
	"context"
	"sync"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/node"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// NewStore returns an empty in-memory node repository (hub off, default
// heartbeat and offline intervals).
func NewStore() port.UnitOfWork[port.NodeRepo] { return newStore() }

// Entropy reads key material from ids (ed25519.GenerateKey(Entropy{ids})).
type Entropy struct{ IDs ids.IDs }

func (r Entropy) Read(p []byte) (int, error) {
	copy(p, r.IDs.Secret(len(p)))
	return len(p), nil
}

// Caller calls the module's operation handlers directly as user.
func Caller(t testing.TB, m *nodemod.Module) func(api.Op, string, any) (any, error) {
	t.Helper()
	return func(op api.Op, user string, params any) (any, error) {
		var h module.Handler
		for _, d := range m.Ops() {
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
}

// HubStatus reads node.hub.status as admin.
func HubStatus(t testing.TB, call func(api.Op, string, any) (any, error)) api.NodeHubStatusResult {
	t.Helper()
	st, err := call(api.OpNodeHubStatus, "admin", &api.Empty{})
	if err != nil {
		t.Fatal(err)
	}
	return st.(api.NodeHubStatusResult)
}

type store struct {
	mu   sync.Mutex
	repo *memRepo
}

func newStore() *store {
	return &store{repo: &memRepo{hub: dn.HubState{Mode: dn.HubOff, HeartbeatSec: dn.DefaultHeartbeatSec, OfflineSec: dn.DefaultOfflineSec}, nodes: map[string]dn.Node{}, tokens: map[string]dn.JoinToken{}, desired: map[string]dn.DesiredEnvelope{}, syncs: map[string]dn.SyncJob{}, restores: map[string]dn.RestoreJob{}, chunks: map[string]map[int][]byte{}, chunkTot: map[string]int{}, pending: map[string]dn.PendingRestoreConfirm{}}}
}

func (m *store) Read(ctx context.Context, fn func(port.NodeRepo) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return fn(m.repo)
}
func (m *store) Write(ctx context.Context, fn func(port.NodeRepo) error) error {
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
