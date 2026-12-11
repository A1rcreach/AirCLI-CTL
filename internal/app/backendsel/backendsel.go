// Package backendsel selects the backend a service's contract names.
package backendsel

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Selector maps backend kinds to backends.
type Selector struct {
	backends map[service.BackendKind]port.Backend
}

var _ port.Backends = (*Selector)(nil)

// New indexes the given backends by kind.
func New(bs ...port.Backend) *Selector {
	s := &Selector{backends: map[service.BackendKind]port.Backend{}}
	for _, b := range bs {
		s.backends[b.Kind()] = b
	}
	return s
}

// For returns the backend of kind k; unknown kinds are invalid.
func (s *Selector) For(k service.BackendKind) (port.Backend, error) {
	b, ok := s.backends[k]
	if !ok {
		return nil, kit.Invalid("unknown backend %q", k)
	}
	return b, nil
}
