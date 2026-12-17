package docker

import "github.com/A1rcreach/AirCLI-CTL/internal/spi"

var _ spi.PathReporter = (*Backend)(nil)

// ObservedPaths implements spi.PathReporter: the host paths of a
// container's bind and volume mounts, or of every compose member's.
func (b *Backend) ObservedPaths(o spi.Observation) []spi.HostPath {
	if !o.Present {
		return nil
	}
	var out []spi.HostPath
	if n := o.Native.Docker; n != nil {
		out = mounted(out, n.Name, n.Mounts)
	}
	if n := o.Native.Compose; n != nil {
		for _, m := range n.Members {
			out = mounted(out, m.Name, m.Mounts)
		}
	}
	return out
}

// mounted appends a container's host-backed mounts (bind, volume).
func mounted(out []spi.HostPath, container string, ms []spi.DockerMount) []spi.HostPath {
	for _, m := range ms {
		if (m.Type == "bind" || m.Type == "volume") && m.Source != "" {
			out = append(out, spi.HostPath{Path: m.Source, Kind: m.Type, Detail: "container " + container, RW: m.RW})
		}
	}
	return out
}
