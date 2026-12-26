// Package hostcap is the host-capability domain: observed abilities of a
// managed server (runtime engines and future host-level agents such as
// telemetry or backup helpers). Authority stays on the node via live probe;
// the hub only caches a snapshot with an observation time, the same way it
// caches inventory.
package hostcap

import (
	"fmt"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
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

// Domain classifies which subsystem owns a declared host capability kind.
type Domain string

const (
	DomainRuntime   Domain = "runtime"
	DomainTelemetry Domain = "telemetry"
	DomainBackup    Domain = "backup"
)

// Descriptor declares one recognized host capability kind in a Catalog.
type Descriptor struct {
	Kind   string
	Domain Domain
}

// Catalog is an immutable, ordered set of declared host capability descriptors.
// Its order defines canonical projection, display, and cache-encoding order.
type Catalog struct {
	order  []Descriptor
	byKind map[string]Descriptor
}

// NewCatalog validates and builds an immutable Catalog from descriptors.
func NewCatalog(descs ...Descriptor) (Catalog, error) {
	order := make([]Descriptor, 0, len(descs))
	byKind := make(map[string]Descriptor, len(descs))
	for _, d := range descs {
		if d.Kind == "" {
			return Catalog{}, fault.New(fault.Invalid, "host capability descriptor kind required")
		}
		if _, dup := byKind[d.Kind]; dup {
			return Catalog{}, fault.New(fault.Invalid, "duplicate host capability descriptor kind %q", d.Kind)
		}
		order = append(order, d)
		byKind[d.Kind] = d
	}
	return Catalog{order: order, byKind: byKind}, nil
}

// MustCatalog builds a Catalog and panics if the static declarations are invalid.
func MustCatalog(descs ...Descriptor) Catalog {
	c, err := NewCatalog(descs...)
	if err != nil {
		panic(err)
	}
	return c
}

// With returns a new Catalog extended with extra descriptors without mutating c.
func (c Catalog) With(extra ...Descriptor) (Catalog, error) {
	combined := make([]Descriptor, 0, len(c.order)+len(extra))
	combined = append(combined, c.order...)
	combined = append(combined, extra...)
	return NewCatalog(combined...)
}

// Descriptors returns a copy of the declared descriptors in canonical order.
func (c Catalog) Descriptors() []Descriptor {
	return slices.Clone(c.order)
}

// Kinds returns the declared capability kinds in canonical order.
func (c Catalog) Kinds() []string {
	out := make([]string, len(c.order))
	for i, d := range c.order {
		out[i] = d.Kind
	}
	return out
}

// Of returns the descriptor for kind if declared in c.
func (c Catalog) Of(kind string) (Descriptor, bool) {
	d, ok := c.byKind[kind]
	return d, ok
}

// Known reports whether kind is declared in c.
func (c Catalog) Known(kind string) bool {
	_, ok := c.byKind[kind]
	return ok
}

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

// Probe is one capability's live observation fields used to project a
// Capability. Callers convert wire/API status into Probe so this package
// stays free of api.
type Probe struct {
	State      string
	Version    string
	Endpoint   string
	Flavor     string
	ReasonKey  string
	ReasonArgs map[string]string
}

// Project projects every descriptor in c from byKind. Declared kinds missing
// from byKind (or with an empty state) become not_installed. This is the single
// projection of a live probe into a Snapshot.
func (c Catalog) Project(byKind map[string]Probe) Snapshot {
	caps := make([]Capability, 0, len(c.order))
	for _, d := range c.order {
		st, ok := byKind[d.Kind]
		if !ok {
			caps = append(caps, Capability{Kind: d.Kind, State: StateNotInstalled})
			continue
		}
		capItem := Capability{
			Kind: d.Kind, State: st.State, Version: st.Version,
			Endpoint: st.Endpoint, Flavor: st.Flavor,
			ReasonKey: st.ReasonKey, ReasonArgs: st.ReasonArgs,
		}
		if capItem.State == "" {
			capItem.State = StateNotInstalled
		}
		caps = append(caps, capItem)
	}
	return Snapshot{Capabilities: caps}
}

// Order sorts capabilities into c's canonical order, preserving any additional
// open-namespace capabilities afterward in their original relative order.
func (c Catalog) Order(caps []Capability) []Capability {
	out := make([]Capability, 0, len(caps))
	for _, d := range c.order {
		if item, ok := sliceOf(caps, d.Kind); ok {
			out = append(out, item)
		}
	}
	for _, item := range caps {
		if !c.Known(item.Kind) {
			out = append(out, item)
		}
	}
	return out
}

// RequireReady fails when kind is not declared in c or when snap does not show
// it ready. Unknown kinds are rejected so callers cannot bypass the catalog.
func (c Catalog) RequireReady(snap Snapshot, kind string) error {
	if !c.Known(kind) {
		return fault.User(fault.NotFound, "err.detail.runtime.missing", map[string]string{"runtime": fmt.Sprint(kind)}, "capability %q is not a declared host capability", kind)
	}
	item, ok := OfKind(snap, kind)
	if !ok {
		return fault.User(fault.Unsupported, "err.detail.host.capability_absent", map[string]string{"runtime": fmt.Sprint(kind)}, "host capability %s has not been observed", kind)
	}
	if item.State != StateReady {
		return fault.User(fault.Unsupported, "err.detail.host.capability_not_ready", map[string]string{"runtime": fmt.Sprint(kind), "state": fmt.Sprint(item.State)}, "host capability %s is %s; ready is required", kind, item.State)
	}
	return nil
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
// asOf <= 0 (never reported) is always stale.
func Stale(asOf, now int64) bool {
	return asOf <= 0 || now-asOf > CacheTTLSec
}

// OfKind returns the capability for kind, if present.
func OfKind(snap Snapshot, kind string) (Capability, bool) {
	return sliceOf(snap.Capabilities, kind)
}

// ValidateReport checks a pushed snapshot before the hub caches it.
// Kind is an open namespace so future host agents (telemetry, backup) may
// report additional kinds without changing this gate; Catalog.RequireReady
// still refuses undeclared kinds.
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
	}
	return nil
}

func sliceOf(caps []Capability, kind string) (Capability, bool) {
	for _, c := range caps {
		if c.Kind == kind {
			return c, true
		}
	}
	return Capability{}, false
}
