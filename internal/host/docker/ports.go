package docker

import (
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

var _ spi.PortReporter = (*Backend)(nil)

// ObservedPorts implements spi.PortReporter for Docker, Podman, and Compose.
// It reports ONLY actual host TCP listening sockets from listeners whose holder
// is verifiably either:
//  1. the running container itself (PID, systemd scope unit, or unified cgroup
//     naming the container's ID — covering --net=host); or
//  2. an explicit container runtime engine unit or known proxy process
//     listening on a TCP HostPort published by that running container.
//
// Unknown holders (PID 0, empty Unit with unknown Comm) and foreign systemd
// services are always rejected (fail-closed, immune to prctl Comm spoofing).
func (b *Backend) ObservedPorts(_ spi.Ref, o spi.Observation, listeners []spi.Listener) []int {
	if !o.Present || len(listeners) == 0 {
		return nil
	}
	seen := map[int]bool{}
	var out []int
	add := func(p int) {
		if p > 0 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	collect := func(status, id string, pid uint32, ports []spi.DockerPort) {
		if status != "running" {
			return
		}
		published := map[int]bool{}
		for _, p := range ports {
			if p.HostPort > 0 && (p.Proto == "" || strings.EqualFold(p.Proto, "tcp")) {
				published[p.HostPort] = true
			}
		}
		for _, l := range listeners {
			if l.Port <= 0 {
				continue
			}
			if (pid > 0 && l.PID == pid) || unitMatchesContainerID(l.Unit, id) || cgroupMatchesContainerID(l.Cgroup, id) {
				add(l.Port)
				continue
			}
			if published[l.Port] && isRuntimeProxyHolder(l) {
				add(l.Port)
			}
		}
	}
	if n := o.Native.Docker; n != nil {
		collect(n.Status, n.ID, n.PID, n.Ports)
	}
	if n := o.Native.Compose; n != nil {
		for _, m := range n.Members {
			collect(m.Status, m.ID, m.PID, m.Ports)
		}
	}
	sort.Ints(out)
	return out
}

// isRuntimeProxyHolder verifies strictly (fail-closed) that l belongs to a
// container engine unit or a known runtime port-proxy process outside any
// foreign container or non-engine systemd service.
func isRuntimeProxyHolder(l spi.Listener) bool {
	if l.PID == 0 {
		return false
	}
	if isAnyContainerScopeOrCgroup(l.Unit, l.Cgroup) {
		return false
	}
	if strings.HasSuffix(l.Unit, ".service") {
		switch l.Unit {
		case "docker.service", "containerd.service", "podman.service", "podman-user.service":
			return true
		}
		if strings.HasPrefix(l.Unit, "user@") {
			return isProxyComm(l.Comm)
		}
		// Any other named systemd service (e.g. secret.service) is strictly
		// rejected regardless of Comm to defeat prctl(PR_SET_NAME) spoofing.
		return false
	}
	return isProxyComm(l.Comm)
}

func isProxyComm(comm string) bool {
	switch comm {
	case "docker-proxy", "rootlesskit", "rootlessport", "pasta", "slirp4netns", "podman", "conmon":
		return true
	}
	return false
}

func isAnyContainerScopeOrCgroup(unit, cg string) bool {
	for _, prefix := range []string{"docker-", "libpod-", "cri-containerd-", "crio-"} {
		if strings.HasPrefix(unit, prefix) && strings.HasSuffix(unit, ".scope") {
			return true
		}
	}
	if cg == "" {
		return false
	}
	for _, seg := range strings.Split(cg, "/") {
		if seg == "docker" || seg == "libpod" || seg == "kubepods" {
			return true
		}
		for _, prefix := range []string{"docker-", "libpod-", "cri-containerd-", "crio-"} {
			if strings.HasPrefix(seg, prefix) && strings.HasSuffix(seg, ".scope") {
				return true
			}
		}
	}
	return false
}

// unitMatchesContainerID matches container cgroup scope units such as
// docker-<id>.scope, libpod-<id>.scope, and cri-containerd-<id>.scope by the
// container's full 64-hex ID or 12-char short ID.
func unitMatchesContainerID(unit, id string) bool {
	if unit == "" || len(id) < 12 {
		return false
	}
	base, ok := strings.CutSuffix(unit, ".scope")
	if !ok {
		return false
	}
	short := id[:12]
	for _, prefix := range []string{"docker-", "libpod-", "cri-containerd-"} {
		if rest, matched := strings.CutPrefix(base, prefix); matched {
			return rest == id || rest == short || strings.HasPrefix(id, rest) && len(rest) >= 12
		}
	}
	return false
}

// cgroupMatchesContainerID handles cgroupfs paths where Unit is empty
// (e.g. /docker/<id> or /kubepods/.../<id>).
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
