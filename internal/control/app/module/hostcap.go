package module

import (
	"context"
	"reflect"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// HostCapabilitySource supplies the live host-capability snapshot of this node.
// Production wires the host agent's runtime.list probe; tests may inject a stub.
type HostCapabilitySource interface {
	HostCapabilities(ctx context.Context) (hostcap.Snapshot, error)
}

// RuntimeListCapabilitySource adapts a live runtime.list probe into a
// HostCapabilitySource via hostcap.DefaultCatalog().
type RuntimeListCapabilitySource struct {
	List func(ctx context.Context) (api.RuntimeListResult, error)
}

// HostCapabilities implements HostCapabilitySource. A nil List fails closed.
func (s RuntimeListCapabilitySource) HostCapabilities(ctx context.Context) (hostcap.Snapshot, error) {
	if s.List == nil {
		return hostcap.Snapshot{}, fault.New(fault.Internal, "host capabilities probe is not wired")
	}
	list, err := s.List(ctx)
	if err != nil {
		return hostcap.Snapshot{}, err
	}
	return SnapshotFromRuntimeList(list), nil
}

// SnapshotFromRuntimeList is the single adapter projecting a live runtime.list
// result into a hostcap.Snapshot using the default capability catalog.
func SnapshotFromRuntimeList(list api.RuntimeListResult) hostcap.Snapshot {
	byKind := make(map[string]hostcap.Probe, len(list.Runtimes))
	for kind, st := range list.Runtimes {
		byKind[kind] = hostcap.Probe{
			State: st.State, Version: st.Version,
			Endpoint: st.Endpoint, Flavor: st.Flavor,
			ReasonKey: st.Reason.Key, ReasonArgs: st.Reason.Args,
		}
	}
	return hostcap.DefaultCatalog().Project(byKind)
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
