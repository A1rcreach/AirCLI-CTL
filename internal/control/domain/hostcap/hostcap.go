// Package hostcap is the host-capability domain: observed abilities of a
// managed server (what runtimes and later host-level agents it can use).
// Authority stays on the node via live probe; the hub only caches a
// snapshot with an observation time, the same way it caches inventory.
package hostcap

import (
	"fmt"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

// Observed states for one host capability. Aligned with spi.RuntimeStatus
// / api.RuntimeStatus so a live probe projects without remapping.
const (
	StateNotInstalled = "not_installed"
	StateStopped      = "stopped"
	StateUnreachable  = "unreachable"
	StateReady        = "ready"
)

// CacheTTLSec is how long a hub-cached snapshot stays fresh for directory
// views (same window as inventory staleness).
const CacheTTLSec int64 = 300

// MaxEntries caps how many capabilities one report may carry.
const MaxEntries = 64

// Capability is one observed host-level ability on a server.
type Capability struct {
	Kind       string
	State      string
	Version    string
	Endpoint   string
	Flavor     string
	ReasonKey  string
	ReasonArgs map[string]string
}

// Snapshot is the non-authoritative directory cache of a node's host
// capabilities. The node's live probe remains authoritative.
type Snapshot struct {
	Capabilities []Capability
}

// Probe is one engine's live observation fields used to project a Capability.
// Callers convert wire/API status into Probe so this package stays free of api.
type Probe struct {
	State      string
	Version    string
	Endpoint   string
	Flavor     string
	ReasonKey  string
	ReasonArgs map[string]string
}

// SnapshotFromProbes projects every HostCapability kind from the runtime
// table. Kinds missing from byKind become not_installed. This is the single
// projection of a live probe into a Snapshot.
func SnapshotFromProbes(byKind map[string]Probe) Snapshot {
	caps := make([]Capability, 0, len(runtimes.All))
	for _, d := range runtimes.All {
		if !d.HostCapability {
			continue
		}
		st, ok := byKind[d.Kind]
		if !ok {
			caps = append(caps, Capability{Kind: d.Kind, State: StateNotInstalled})
			continue
		}
		c := Capability{
			Kind: d.Kind, State: st.State, Version: st.Version,
			Endpoint: st.Endpoint, Flavor: st.Flavor,
			ReasonKey: st.ReasonKey, ReasonArgs: st.ReasonArgs,
		}
		if c.State == "" {
			c.State = StateNotInstalled
		}
		caps = append(caps, c)
	}
	return Snapshot{Capabilities: caps}
}

// ValidState reports whether s is a known observation state.
func ValidState(s string) bool {
	switch s {
	case StateNotInstalled, StateStopped, StateUnreachable, StateReady:
		return true
	}
	return false
}

// Stale reports whether a cached snapshot with asOf is expired at now.
// asOf 0 (never reported) is always stale.
func Stale(asOf, now int64) bool {
	return asOf <= 0 || now-asOf > CacheTTLSec
}

// OfKind returns the capability for kind, if present.
func OfKind(snap Snapshot, kind string) (Capability, bool) {
	for _, c := range snap.Capabilities {
		if c.Kind == kind {
			return c, true
		}
	}
	return Capability{}, false
}

// RequireReady fails when kind is a declared host capability and the
// snapshot does not show it ready. Unknown kinds that are not host
// capabilities are rejected so callers cannot bypass the table.
func RequireReady(snap Snapshot, kind string) error {
	d, ok := runtimes.Of(kind)
	if !ok || !d.HostCapability {
		return fault.User(fault.NotFound, "err.detail.runtime.missing", map[string]string{"runtime": fmt.Sprint(kind)}, "runtime %q is not a host capability", kind)
	}
	c, ok := OfKind(snap, kind)
	if !ok {
		return fault.User(fault.Unsupported, "err.detail.host.capability_absent", map[string]string{"runtime": fmt.Sprint(kind)}, "host capability %s has not been observed", kind)
	}
	if c.State != StateReady {
		return fault.User(fault.Unsupported, "err.detail.host.capability_not_ready", map[string]string{"runtime": fmt.Sprint(kind), "state": fmt.Sprint(c.State)}, "host capability %s is %s; ready is required", kind, c.State)
	}
	return nil
}

// ValidateReport checks a pushed snapshot before the hub caches it.
func ValidateReport(snap Snapshot) error {
	if len(snap.Capabilities) > MaxEntries {
		return fault.User(fault.Invalid, "err.detail.node.too_many_capabilities", nil, "too many capabilities")
	}
	seen := make(map[string]struct{}, len(snap.Capabilities))
	for _, c := range snap.Capabilities {
		if c.Kind == "" {
			return fault.User(fault.Invalid, "err.detail.host.capability_kind_required", nil, "capability kind required")
		}
		if _, dup := seen[c.Kind]; dup {
			return fault.User(fault.Invalid, "err.detail.host.capability_kind_duplicate", map[string]string{"runtime": fmt.Sprint(c.Kind)}, "duplicate capability kind %s", c.Kind)
		}
		seen[c.Kind] = struct{}{}
		if !ValidState(c.State) {
			return fault.User(fault.Invalid, "err.detail.host.capability_state", map[string]string{"state": fmt.Sprint(c.State)}, "unknown capability state %s", c.State)
		}
		// Kind is an open namespace: runtime engines are declared on the
		// runtimes table; later host agents (telemetry probes, backup
		// helpers) may report additional kinds without changing this gate.
		// RequireReady still refuses kinds that are not HostCapability runtimes.
	}
	return nil
}

// OrderByRuntimeTable sorts capabilities into internal/runtimes display order.
func OrderByRuntimeTable(caps []Capability) []Capability {
	order := runtimes.Kinds()
	out := make([]Capability, 0, len(caps))
	for _, kind := range order {
		if c, ok := sliceOf(caps, kind); ok {
			out = append(out, c)
		}
	}
	for _, c := range caps {
		if !slices.Contains(order, c.Kind) {
			out = append(out, c)
		}
	}
	return out
}

func sliceOf(caps []Capability, kind string) (Capability, bool) {
	for _, c := range caps {
		if c.Kind == kind {
			return c, true
		}
	}
	return Capability{}, false
}
