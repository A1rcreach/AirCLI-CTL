// Package runtimes is the one table of the runtimes services live in:
// their names and the facts about them both planes and the wire share
// (whether a service there has an enabled state, may be plain, lives in
// a service root). It is a pure L0 leaf: the host agent's and the
// control service's domains, the API contract (api.Runtimes) and the
// clients read it; nothing else names a runtime by a literal. What a
// runtime does on the machine is its SPI backend's (internal/spi keeps
// its own kind type; a test holds it to this table); how the control
// service validates and renders a runtime's contract is its
// RuntimeTraits (control/domain/service).
package runtimes

import "slices"

// Runtime kinds.
const (
	Systemd = "systemd"
	Docker  = "docker"
	Kube    = "kube"
)

// Service origins (a registration's): airctl owns the artifact, took an
// external one over, or only records and supervises it.
const (
	OriginManaged    = "managed"
	OriginAdopted    = "adopted"
	OriginRegistered = "registered"
)

// Descriptor is what every plane knows of one runtime.
type Descriptor struct {
	// Kind names the runtime (systemd|docker|kube).
	Kind string `json:"kind"`
	// HasEnabled: a managed or adopted service there has an enabled
	// state besides running (systemd's enablement); elsewhere the runtime
	// decides (a container's restart policy, a workload's existence).
	HasEnabled bool `json:"has_enabled"`
	// NoEnabled says why a service there has no enabled state ("" when
	// it has one).
	NoEnabled string `json:"no_enabled,omitempty"`
	// Plain: a managed service there may be plain (ops identity, strict
	// hardening, no exceptions: the auto policy is open to it).
	Plain bool `json:"plain"`
	// HomeOrigins are the origins whose services there live in a managed
	// service root (have a service directory).
	HomeOrigins []string `json:"home_origins"`
	// Artifact: airctl renders an artifact (a unit, a drop-in) for a
	// managed or adopted service there.
	Artifact bool `json:"artifact"`
	// HostCapability marks this runtime kind as an observed ability of the
	// managed server itself (not a property of a service root). Submodules
	// that need the engine declare this kind and check it on the target
	// server; module startup does not.
	HostCapability bool `json:"host_capability"`
}

// All are the runtimes, in display order.
var All = []Descriptor{
	{Kind: Systemd, HasEnabled: true, Plain: true, HomeOrigins: []string{OriginManaged, OriginAdopted}, Artifact: true, HostCapability: true},
	{Kind: Docker, NoEnabled: "a container has no enabled state (its restart policy decides)", HomeOrigins: []string{OriginManaged}, HostCapability: true},
	{Kind: Kube, NoEnabled: "a Kubernetes workload has no enabled state (it runs while it exists)", HomeOrigins: []string{OriginManaged}, HostCapability: true},
}

// Origins lists the origins.
var Origins = []string{OriginManaged, OriginAdopted, OriginRegistered}

// Of is the descriptor of kind.
func Of(kind string) (Descriptor, bool) {
	i := slices.IndexFunc(All, func(d Descriptor) bool { return d.Kind == kind })
	if i < 0 {
		return Descriptor{}, false
	}
	return All[i], true
}

// Known reports whether kind is a runtime.
func Known(kind string) bool {
	_, ok := Of(kind)
	return ok
}

// Kinds lists the runtime kinds, in display order.
func Kinds() []string {
	out := make([]string, len(All))
	for i, d := range All {
		out[i] = d.Kind
	}
	return out
}

// NeedsHome reports whether a service of origin on kind lives in a
// managed service root (has a service directory).
func NeedsHome(origin, kind string) bool {
	d, ok := Of(kind)
	return ok && slices.Contains(d.HomeOrigins, origin)
}

// EnabledRequired reports whether a service of origin on kind declares
// its enabled state: a managed or adopted one on a runtime that has it
// (a registration's is checked only when given).
func EnabledRequired(origin, kind string) bool {
	d, ok := Of(kind)
	return ok && d.HasEnabled && origin != OriginRegistered
}

// Renders reports whether airctl renders an artifact for a service of
// origin on kind.
func Renders(origin, kind string) bool {
	d, ok := Of(kind)
	return ok && d.Artifact && origin != OriginRegistered
}

// MayBePlain reports whether a service on kind may be plain.
func MayBePlain(kind string) bool {
	d, ok := Of(kind)
	return ok && d.Plain
}
