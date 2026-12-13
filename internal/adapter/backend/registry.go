// Package backend is the registry of service backends (strategy pattern):
// each backend (systemd, nohup, …) implements spi.Backend in its own
// sub-package, and the registry selects one by the kind a registration
// names.
package backend

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Registry maps backend kinds to backends.
type Registry struct {
	byKind map[string]spi.Backend
}

var _ spi.Backends = (*Registry)(nil)

// NewRegistry indexes the given backends by kind.
func NewRegistry(bs ...spi.Backend) *Registry {
	r := &Registry{byKind: map[string]spi.Backend{}}
	for _, b := range bs {
		r.byKind[b.Kind()] = b
	}
	return r
}

// For returns the backend of kind k; an unknown kind is invalid input.
func (r *Registry) For(k string) (spi.Backend, error) {
	b, ok := r.byKind[k]
	if !ok {
		return nil, fault.New(fault.Invalid, "unknown backend %q", k)
	}
	return b, nil
}
