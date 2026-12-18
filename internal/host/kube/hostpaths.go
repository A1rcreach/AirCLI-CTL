package kube

import "github.com/A1rcreach/AirCLI-CTL/internal/spi"

var _ spi.PathReporter = (*Backend)(nil)

// ObservedPaths implements spi.PathReporter: the node paths a workload's
// pod template mounts.
func (b *Backend) ObservedPaths(o spi.Observation) []spi.HostPath {
	n := o.Native.Kube
	if !o.Present || n == nil {
		return nil
	}
	out := make([]spi.HostPath, 0, len(n.HostPaths))
	for _, p := range n.HostPaths {
		out = append(out, spi.HostPath{Path: p, Kind: "hostPath", Detail: n.Kind + " " + n.Namespace + "/" + n.Name, RW: true})
	}
	return out
}
