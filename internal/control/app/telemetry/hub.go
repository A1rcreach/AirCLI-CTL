// Package telemetry implements the Hub's real-time Komari-grade host
// telemetry ring buffer and broadcast hub, fed by Spoke StreamTelemetry
// frames without amplifying SQLite write load.
package telemetry

import (
	"context"
	"encoding/json"
	"sync"
)

// Sample is one whole-host telemetry point ingested from a node.
type Sample struct {
	NodeID           string  `json:"node_id"`
	TimestampUnix    int64   `json:"ts"`
	CPUPercent       float64 `json:"cpu_percent"`
	Load1            float64 `json:"load1"`
	Load5            float64 `json:"load5"`
	Load15           float64 `json:"load15"`
	MemUsedBytes     uint64  `json:"mem_used_bytes"`
	MemTotalBytes    uint64  `json:"mem_total_bytes"`
	SwapUsedBytes    uint64  `json:"swap_used_bytes"`
	SwapTotalBytes   uint64  `json:"swap_total_bytes"`
	DiskUsedBytes    uint64  `json:"disk_used_bytes"`
	DiskTotalBytes   uint64  `json:"disk_total_bytes"`
	NetRxBytesPerSec float64 `json:"net_rx_bps"`
	NetTxBytesPerSec float64 `json:"net_tx_bps"`
	NetRxTotalBytes  uint64  `json:"net_rx_total_bytes"`
	NetTxTotalBytes  uint64  `json:"net_tx_total_bytes"`
	UptimeSec        int64   `json:"uptime_sec"`
}

const defaultRingCapacity = 450 // ~15 minutes at 2s intervals

type ring struct {
	buf  []Sample
	head int
	full bool
}

func newRing(cap int) *ring {
	return &ring{buf: make([]Sample, cap)}
}

func (r *ring) push(s Sample) {
	r.buf[r.head] = s
	r.head = (r.head + 1) % len(r.buf)
	if r.head == 0 {
		r.full = true
	}
}

func (r *ring) latest() (Sample, bool) {
	if !r.full && r.head == 0 {
		return Sample{}, false
	}
	idx := r.head - 1
	if idx < 0 {
		idx = len(r.buf) - 1
	}
	return r.buf[idx], true
}

func (r *ring) all() []Sample {
	if !r.full {
		out := make([]Sample, r.head)
		copy(out, r.buf[:r.head])
		return out
	}
	out := make([]Sample, len(r.buf))
	n := copy(out, r.buf[r.head:])
	copy(out[n:], r.buf[:r.head])
	return out
}

// Hub stores recent telemetry points per node in memory and notifies live
// subscribers.
type Hub struct {
	capacity int

	mu    sync.RWMutex
	nodes map[string]*ring
	subs  map[chan Sample]struct{}
}

// NewHub creates a TelemetryHub with the given per-node ring capacity (default 450).
func NewHub(capacity int) *Hub {
	if capacity <= 0 {
		capacity = defaultRingCapacity
	}
	return &Hub{
		capacity: capacity,
		nodes:    map[string]*ring{},
		subs:     map[chan Sample]struct{}{},
	}
}

// Ingest decodes a raw JSON telemetry frame from nodeID and records it.
// Matches node.TelemetrySink.
func (h *Hub) Ingest(_ context.Context, nodeID string, raw []byte) {
	var s Sample
	if err := json.Unmarshal(raw, &s); err != nil {
		return
	}
	s.NodeID = nodeID
	h.Record(s)
}

// Record stores s in nodeID's ring buffer and broadcasts to non-blocking subscribers.
func (h *Hub) Record(s Sample) {
	h.mu.Lock()
	r, ok := h.nodes[s.NodeID]
	if !ok {
		r = newRing(h.capacity)
		h.nodes[s.NodeID] = r
	}
	r.push(s)
	for ch := range h.subs {
		select {
		case ch <- s:
		default:
		}
	}
	h.mu.Unlock()
}

// Latest returns the most recent Sample for nodeID.
func (h *Hub) Latest(nodeID string) (Sample, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	r, ok := h.nodes[nodeID]
	if !ok {
		return Sample{}, false
	}
	return r.latest()
}

// Series returns the ordered history of recent samples for nodeID.
func (h *Hub) Series(nodeID string) []Sample {
	h.mu.RLock()
	defer h.mu.RUnlock()
	r, ok := h.nodes[nodeID]
	if !ok {
		return nil
	}
	return r.all()
}

// AllLatest returns the latest sample for every node that has reported.
func (h *Hub) AllLatest() map[string]Sample {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make(map[string]Sample, len(h.nodes))
	for id, r := range h.nodes {
		if s, ok := r.latest(); ok {
			out[id] = s
		}
	}
	return out
}

// Subscribe returns a buffered channel receiving live samples and an unsubscribe func.
func (h *Hub) Subscribe() (<-chan Sample, func()) {
	ch := make(chan Sample, 64)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}
}
