package telemetry

import (
	"fmt"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// OnlineState tracks node liveness with hysteresis to avoid flapping alerts.
type OnlineState int

const (
	StateUnknown OnlineState = iota
	StateOnline
	StateSuspect
	StateOffline
)

// AlertPolicy configures liveness hysteresis and multi-dimensional threshold debounce.
type AlertPolicy struct {
	OfflineAfterSec int64
	RecoverFrames   int
	ForSec          int64
	RecoverForSec   int64
	CooldownSec     int64
	CPUBreach       float64
	CPURecover      float64
	MemBreach       float64
	MemRecover      float64
	DiskBreach      float64
	DiskRecover     float64
	InodeBreach     float64
	InodeRecover    float64
	PSIBreach       float64
	PSIRecover      float64
}

// DefaultAlertPolicy returns production Sentinel alerting thresholds.
func DefaultAlertPolicy() AlertPolicy {
	return AlertPolicy{
		OfflineAfterSec: offlineAfterSec,
		RecoverFrames:   2,
		ForSec:          60,
		RecoverForSec:   30,
		CooldownSec:     alertCooldownSec,
		CPUBreach:       95,
		CPURecover:      85,
		MemBreach:       95,
		MemRecover:      85,
		DiskBreach:      95,
		DiskRecover:     85,
		InodeBreach:     95,
		InodeRecover:    85,
		PSIBreach:       50,
		PSIRecover:      30,
	}
}

type ruleState struct {
	breachSince  int64
	recoverSince int64
	firing       bool
	lastFiredAt  int64
}

// AlertEvent is one Sentinel alert transition (firing or resolved) with a stable fingerprint.
type AlertEvent struct {
	NodeID      string
	Topic       string
	Severity    string
	State       string // "firing" | "resolved"
	Fingerprint string
	Key         string
	Args        map[string]any
}

type nodeAlertMachine struct {
	online        OnlineState
	consecutiveOK int
	rules         map[string]*ruleState
}

func newNodeAlertMachine() *nodeAlertMachine {
	return &nodeAlertMachine{
		online: StateUnknown,
		rules:  map[string]*ruleState{},
	}
}

// onSample updates liveness on each received frame and returns a recovery
// notification once an offline node has delivered RecoverFrames consecutive frames.
func (m *nodeAlertMachine) onSample(nodeID string, policy AlertPolicy) *AlertEvent {
	need := policy.RecoverFrames
	if need <= 0 {
		need = 2
	}
	m.consecutiveOK++
	switch m.online {
	case StateOffline:
		if m.consecutiveOK >= need {
			m.online = StateOnline
			return &AlertEvent{
				NodeID: nodeID, Topic: "node.online", Severity: "info",
				State: "resolved", Fingerprint: "sentinel:" + nodeID + ":online",
				Key: "notify.node.online", Args: map[string]any{"node": nodeID},
			}
		}
	case StateUnknown, StateSuspect:
		m.online = StateOnline
	}
	return nil
}

// evaluate runs the liveness state machine and all independent metric rules.
func (m *nodeAlertMachine) evaluate(nodeID string, now, lastSeen int64, snap api.NodeTelemetrySnapshot, policy AlertPolicy) []AlertEvent {
	var out []AlertEvent

	// 1. Online state machine: Unknown -> Online -> Suspect -> Offline
	if now > 0 && lastSeen > 0 {
		offAfter := policy.OfflineAfterSec
		if offAfter <= 0 {
			offAfter = offlineAfterSec
		}
		age := now - lastSeen
		if age > offAfter {
			m.consecutiveOK = 0
			if m.online != StateOffline {
				m.online = StateOffline
				out = append(out, AlertEvent{
					NodeID: nodeID, Topic: "node.offline", Severity: "critical",
					State: "firing", Fingerprint: "sentinel:" + nodeID + ":online",
					Key: "notify.node.offline", Args: map[string]any{"node": nodeID},
				})
			}
			// Do not evaluate stale threshold metrics while node is offline.
			return out
		}
		if age > offAfter/2 && m.online == StateOnline {
			m.online = StateSuspect
		}
	}

	// 2. Independent multi-dimensional rules (no else-if masking!)
	evalMetric := func(key, metric, target, severity string, val float64, breach, recoverAt bool, forSec int64) {
		st, ok := m.rules[key]
		if !ok {
			st = &ruleState{}
			m.rules[key] = st
		}
		if breach {
			st.recoverSince = 0
			if st.breachSince == 0 {
				st.breachSince = now
			}
			sustained := forSec <= 0 || (now > 0 && now-st.breachSince >= forSec)
			cooldownOK := !st.firing || policy.CooldownSec <= 0 || (now > 0 && now-st.lastFiredAt >= policy.CooldownSec)
			if sustained && cooldownOK {
				st.firing = true
				st.lastFiredAt = now
				args := map[string]any{"node": nodeID, "metric": metric, "value": int(val)}
				if target != "" {
					args["target"] = target
				}
				out = append(out, AlertEvent{
					NodeID: nodeID, Topic: "node.threshold", Severity: severity,
					State: "firing", Fingerprint: "sentinel:" + nodeID + ":" + key,
					Key: "notify.node.threshold", Args: args,
				})
			}
			return
		}
		st.breachSince = 0
		if st.firing && recoverAt {
			if st.recoverSince == 0 {
				st.recoverSince = now
			}
			if policy.RecoverForSec <= 0 || (now > 0 && now-st.recoverSince >= policy.RecoverForSec) {
				st.firing = false
				st.recoverSince = 0
				args := map[string]any{"node": nodeID, "metric": metric, "value": int(val)}
				if target != "" {
					args["target"] = target
				}
				out = append(out, AlertEvent{
					NodeID: nodeID, Topic: "node.threshold.resolved", Severity: "info",
					State: "resolved", Fingerprint: "sentinel:" + nodeID + ":" + key,
					Key: "notify.node.threshold.resolved", Args: args,
				})
			}
		} else {
			st.recoverSince = 0
		}
	}

	if snap.CPUPercent != nil {
		v := *snap.CPUPercent
		evalMetric("cpu", "cpu", "", "warning", v, v >= policy.CPUBreach, v <= policy.CPURecover, policy.ForSec)
	}
	if snap.MemTotalBytes != nil && *snap.MemTotalBytes > 0 && snap.MemUsedBytes != nil {
		v := float64(*snap.MemUsedBytes) / float64(*snap.MemTotalBytes) * 100.0
		evalMetric("memory", "memory", "", "warning", v, v >= policy.MemBreach, v <= policy.MemRecover, policy.ForSec)
	}
	if len(snap.Mounts) > 0 {
		mounts := make([]api.NodeTelemetryMount, len(snap.Mounts))
		copy(mounts, snap.Mounts)
		sort.Slice(mounts, func(i, j int) bool { return mounts[i].Mount < mounts[j].Mount })
		for _, mnt := range mounts {
			if mnt.TotalBytes > 0 {
				v := float64(mnt.UsedBytes) / float64(mnt.TotalBytes) * 100.0
				evalMetric("disk:"+mnt.Mount, "disk", mnt.Mount, "warning", v, v >= policy.DiskBreach, v <= policy.DiskRecover, policy.ForSec)
			}
			if mnt.InodeUsedPct != nil {
				v := *mnt.InodeUsedPct
				evalMetric("inode:"+mnt.Mount, "inode", mnt.Mount, "warning", v, v >= policy.InodeBreach, v <= policy.InodeRecover, policy.ForSec)
			}
		}
	} else if snap.DiskTotalBytes != nil && *snap.DiskTotalBytes > 0 && snap.DiskUsedBytes != nil {
		target := snap.DiskMount
		if target == "" {
			target = "/"
		}
		v := float64(*snap.DiskUsedBytes) / float64(*snap.DiskTotalBytes) * 100.0
		evalMetric("disk:"+target, "disk", target, "warning", v, v >= policy.DiskBreach, v <= policy.DiskRecover, policy.ForSec)
	}
	if snap.PSICPUSome != nil {
		v := *snap.PSICPUSome
		evalMetric("psi:cpu", "psi_cpu", "", "warning", v, v >= policy.PSIBreach, v <= policy.PSIRecover, policy.ForSec)
	}
	if snap.PSIIOSome != nil {
		v := *snap.PSIIOSome
		evalMetric("psi:io", "psi_io", "", "warning", v, v >= policy.PSIBreach, v <= policy.PSIRecover, policy.ForSec)
	}
	if snap.Capabilities != nil {
		if sd := snap.Capabilities.Systemd; sd != nil && sd.Status == "ready" {
			v := float64(sd.FailedCount)
			evalMetric("systemd:failed", "systemd_failed", "", "warning", v, sd.FailedCount > 0, sd.FailedCount == 0, policy.ForSec)
		}
		if sm := snap.Capabilities.SMART; sm != nil {
			for _, d := range sm.Disks {
				if d.Healthy != nil {
					bad := !*d.Healthy
					val := 0.0
					if bad {
						val = 1.0
					}
					evalMetric(fmt.Sprintf("smart:%s", d.Device), "smart", d.Device, "critical", val, bad, !bad, 0)
				}
			}
		}
		if raid := snap.Capabilities.RAID; raid != nil {
			for _, a := range raid.Arrays {
				val := 0.0
				if a.Degraded {
					val = 1.0
				}
				evalMetric(fmt.Sprintf("raid:%s", a.Name), "raid", a.Name, "critical", val, a.Degraded, !a.Degraded, 0)
			}
		}
		if zfs := snap.Capabilities.ZFS; zfs != nil {
			for _, p := range zfs.Pools {
				val := 0.0
				if p.Degraded {
					val = 1.0
				}
				evalMetric(fmt.Sprintf("zfs:%s", p.Name), "zfs", p.Name, "critical", val, p.Degraded, !p.Degraded, 0)
			}
		}
	}

	return out
}
