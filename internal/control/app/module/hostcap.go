package module

import (
	"context"
	"reflect"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// HostCapabilitySource supplies the live host-capability snapshot of this node.
// Production wires a composite source combining runtime and telemetry probers;
// tests may inject a stub.
type HostCapabilitySource interface {
	HostCapabilities(ctx context.Context) (hostcap.Snapshot, error)
}

// HostCapabilityProber contributes live observations for one host capability
// domain (e.g. runtime engines or Sentinel telemetry) before projection.
type HostCapabilityProber interface {
	ProbeHostCapabilities(ctx context.Context) (map[string]hostcap.Probe, error)
}

// HostCapabilityProberFunc adapts a plain function to HostCapabilityProber.
type HostCapabilityProberFunc func(ctx context.Context) (map[string]hostcap.Probe, error)

// ProbeHostCapabilities implements HostCapabilityProber.
func (f HostCapabilityProberFunc) ProbeHostCapabilities(ctx context.Context) (map[string]hostcap.Probe, error) {
	return f(ctx)
}

// CompositeHostCapabilitySource merges live probes from multiple domain
// contributors and projects the combined map once through hostcap.DefaultCatalog().
// Missing, nil, failing, or overlapping probers fail closed.
type CompositeHostCapabilitySource struct {
	Probers []HostCapabilityProber
}

// HostCapabilities implements HostCapabilitySource.
func (s CompositeHostCapabilitySource) HostCapabilities(ctx context.Context) (hostcap.Snapshot, error) {
	if len(s.Probers) == 0 {
		return hostcap.Snapshot{}, fault.New(fault.Internal, "host capabilities probe is not wired")
	}
	merged := make(map[string]hostcap.Probe)
	for _, p := range s.Probers {
		if p == nil {
			return hostcap.Snapshot{}, fault.New(fault.Internal, "host capabilities prober is nil")
		}
		part, err := p.ProbeHostCapabilities(ctx)
		if err != nil {
			return hostcap.Snapshot{}, err
		}
		for kind, probe := range part {
			if _, dup := merged[kind]; dup {
				return hostcap.Snapshot{}, fault.New(fault.Internal, "duplicate host capability probe for %q", kind)
			}
			merged[kind] = probe
		}
	}
	return hostcap.DefaultCatalog().Project(merged), nil
}

// RuntimeListCapabilitySource adapts a live runtime.list probe into both a
// HostCapabilityProber and a standalone HostCapabilitySource.
type RuntimeListCapabilitySource struct {
	List func(ctx context.Context) (api.RuntimeListResult, error)
}

// ProbeHostCapabilities implements HostCapabilityProber. A nil List fails closed.
func (s RuntimeListCapabilitySource) ProbeHostCapabilities(ctx context.Context) (map[string]hostcap.Probe, error) {
	if s.List == nil {
		return nil, fault.New(fault.Internal, "host capabilities probe is not wired")
	}
	list, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	return probesFromRuntimeList(list), nil
}

// HostCapabilities implements HostCapabilitySource. A nil List fails closed.
func (s RuntimeListCapabilitySource) HostCapabilities(ctx context.Context) (hostcap.Snapshot, error) {
	byKind, err := s.ProbeHostCapabilities(ctx)
	if err != nil {
		return hostcap.Snapshot{}, err
	}
	return hostcap.DefaultCatalog().Project(byKind), nil
}

func probesFromRuntimeList(list api.RuntimeListResult) map[string]hostcap.Probe {
	byKind := make(map[string]hostcap.Probe, len(list.Runtimes))
	for kind, st := range list.Runtimes {
		byKind[kind] = hostcap.Probe{
			State: st.State, Version: st.Version,
			Endpoint: st.Endpoint, Flavor: st.Flavor,
			ReasonKey: st.Reason.Key, ReasonArgs: st.Reason.Args,
		}
	}
	return byKind
}

// SnapshotFromRuntimeList is the single adapter projecting a live runtime.list
// result into a hostcap.Snapshot using the default capability catalog.
func SnapshotFromRuntimeList(list api.RuntimeListResult) hostcap.Snapshot {
	return hostcap.DefaultCatalog().Project(probesFromRuntimeList(list))
}

// HostCapRequirement resolves which host capability kind (if any) an operation
// requires to be ready on the target execution node before Handler runs.
// Returning "" means this invocation requires no host capability gate.
type HostCapRequirement func(ctx context.Context, c *Call) (string, error)

// RequireHostCap declares a static host capability kind required on the target
// execution node (e.g. runtimes.Docker for runtime.docker.inventory).
func RequireHostCap(kind string) HostCapRequirement {
	return func(context.Context, *Call) (string, error) { return kind, nil }
}

// TypedHostCap wraps a strongly-typed HostCapRequirement resolver using
// DecodeTypedParams, matching TypedHandler and TypedResourceLoader.
func TypedHostCap[P any](fn func(ctx context.Context, c *Call, p *P) (string, error)) HostCapRequirement {
	want := reflect.TypeFor[*P]()
	return func(ctx context.Context, c *Call) (string, error) {
		if p, ok := DecodeTypedParams[P](c.Params); ok {
			return fn(ctx, c, p)
		}
		return "", fault.New(fault.Internal, "hostcap params type mismatch: got %T, want %s", c.Params, want)
	}
}
