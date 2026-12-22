package kube

import (
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

var _ spi.PortReporter = (*Backend)(nil)

// ObservedPorts implements spi.PortReporter for Kubernetes workloads.
// It attributes a host listening socket ONLY when its holder's systemd unit or
// unified cgroup path matches a running pod's UID or container ID (fail-closed:
// never guesses from declared hostPort numbers).
func (b *Backend) ObservedPorts(_ spi.Ref, o spi.Observation, listeners []spi.Listener) []int {
	n := o.Native.Kube
	if !o.Present || n == nil {
		return nil
	}
	var podUIDs, containerIDs []string
	for _, p := range n.Pods {
		if !strings.EqualFold(p.Phase, "Running") {
			continue
		}
		if p.UID != "" {
			podUIDs = append(podUIDs, p.UID)
		}
		containerIDs = append(containerIDs, p.ContainerIDs...)
	}
	if len(podUIDs) == 0 && len(containerIDs) == 0 {
		return nil
	}
	seen := map[int]bool{}
	var out []int
	for _, l := range listeners {
		if l.Port <= 0 || seen[l.Port] {
			continue
		}
		if listenerBelongsToPods(l, podUIDs, containerIDs) {
			seen[l.Port] = true
			out = append(out, l.Port)
		}
	}
	sort.Ints(out)
	return out
}

func stripContainerIDScheme(raw string) string {
	if raw == "" {
		return ""
	}
	if _, after, ok := strings.Cut(raw, "://"); ok {
		return strings.TrimSpace(after)
	}
	return strings.TrimSpace(raw)
}

func listenerBelongsToPods(l spi.Listener, podUIDs, containerIDs []string) bool {
	for _, cid := range containerIDs {
		if unitMatchesContainerID(l.Unit, cid) || cgroupMatchesContainerID(l.Cgroup, cid) {
			return true
		}
	}
	for _, uid := range podUIDs {
		if cgroupMatchesPodUID(l.Cgroup, uid) || unitMatchesPodUID(l.Unit, uid) {
			return true
		}
	}
	return false
}

func unitMatchesContainerID(unit, id string) bool {
	if unit == "" || len(id) < 12 {
		return false
	}
	base, ok := strings.CutSuffix(unit, ".scope")
	if !ok {
		return false
	}
	for _, prefix := range []string{"cri-containerd-", "crio-", "docker-", "libpod-"} {
		if rest, matched := strings.CutPrefix(base, prefix); matched {
			return rest == id || (len(rest) >= 12 && strings.HasPrefix(id, rest))
		}
	}
	return false
}

func cgroupMatchesContainerID(cg, id string) bool {
	if cg == "" || len(id) < 12 {
		return false
	}
	for _, seg := range strings.Split(cg, "/") {
		if seg == "" {
			continue
		}
		if seg == id || (len(seg) >= 12 && strings.HasPrefix(id, seg)) || unitMatchesContainerID(seg, id) {
			return true
		}
	}
	return false
}

func unitMatchesPodUID(unit, uid string) bool {
	if unit == "" || uid == "" {
		return false
	}
	underscored := strings.ReplaceAll(uid, "-", "_")
	return strings.Contains(unit, "pod"+uid) || strings.Contains(unit, "pod"+underscored)
}

func cgroupMatchesPodUID(cg, uid string) bool {
	if cg == "" || uid == "" {
		return false
	}
	underscored := strings.ReplaceAll(uid, "-", "_")
	for _, seg := range strings.Split(cg, "/") {
		if seg == "" {
			continue
		}
		if seg == "pod"+uid || seg == "pod"+underscored ||
			strings.HasPrefix(seg, "kubepods-") && (strings.Contains(seg, "pod"+uid) || strings.Contains(seg, "pod"+underscored)) {
			return true
		}
	}
	return false
}
