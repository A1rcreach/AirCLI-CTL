package telemetry

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
)

// ProbeHostCapabilities implements module.HostCapabilityProber for the native
// Sentinel telemetry agent on this host.
//
// State semantics are strictly observational:
//   - ready:         local host has a fresh online telemetry snapshot
//   - unreachable:   local host previously reported but is now stale/offline,
//     or the local sampler exited with an error
//   - not_installed: neither local stream nor spoke stream is wired
//   - stopped:       stream is wired but no sample has been observed yet
func (h *Hub) ProbeHostCapabilities(_ context.Context) (map[string]hostcap.Probe, error) {
	now := h.nowTime().Unix()
	h.mu.RLock()
	id := h.localNodeID
	if id == "" {
		id = LocalNodeID
	}
	ns, ok := h.nodes[id]
	var lastSeen int64
	if ok {
		lastSeen = ns.lastSeen
	}
	streamErr := h.localStreamErr
	wired := h.RunLocal != nil || h.SkipLocalStream
	h.mu.RUnlock()

	var p hostcap.Probe
	switch {
	case lastSeen > 0 && (now == 0 || now-lastSeen <= offlineAfterSec):
		p = hostcap.Probe{State: hostcap.StateReady}
	case lastSeen > 0:
		p = hostcap.Probe{State: hostcap.StateUnreachable}
	case streamErr != nil:
		p = hostcap.Probe{State: hostcap.StateUnreachable}
	case !wired:
		p = hostcap.Probe{State: hostcap.StateNotInstalled}
	default:
		p = hostcap.Probe{State: hostcap.StateStopped}
	}
	return map[string]hostcap.Probe{
		hostcap.TelemetrySentinel: p,
	}, nil
}
