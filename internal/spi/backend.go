package spi

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Observation is backend-neutral live state.
type Observation struct {
	Present        bool
	LoadState      string
	ActiveState    string
	SubState       string
	UnitFileState  string
	FragmentPath   string
	ArtifactDigest string // sha256 of the artifact on disk ("" = none)
	DropIns        []string
	ExecStart      []string
	User, Group    string
	WorkingDir     string
	MainPID        uint32
	NRestarts      uint32
	ExecMainStatus int32
}

// Active reports whether the service is running or starting.
func (o Observation) Active() bool {
	return o.ActiveState == "active" || o.ActiveState == "activating" || o.ActiveState == "reloading"
}

// Backend observes one runtime: the plan executors change the machine,
// a backend only reports it. Implemented in host/systemd and host/nohup.
type Backend interface {
	Kind() string
	// Observe reports the live state of a registered service.
	Observe(ctx context.Context, s machine.Service) (Observation, error)
	// Current returns airctl's artifact of unit as installed (nil: none).
	Current(ctx context.Context, unit string) ([]byte, error)
	// Logs returns the last lines of the unit's log.
	Logs(ctx context.Context, unit string, lines int) ([]string, error)
}

// Backends selects the backend of a service.
type Backends interface {
	For(kind string) (Backend, error)
}

// BackendSet is the backends by kind, as the composition root picks them.
type BackendSet map[string]Backend

var _ Backends = BackendSet(nil)

// NewBackendSet indexes bs by their kind.
func NewBackendSet(bs ...Backend) BackendSet {
	s := BackendSet{}
	for _, b := range bs {
		s[b.Kind()] = b
	}
	return s
}

// For returns the backend of kind k; an unknown kind is invalid input.
func (s BackendSet) For(k string) (Backend, error) {
	if b, ok := s[k]; ok {
		return b, nil
	}
	return nil, fault.New(fault.Invalid, "unknown backend %q", k)
}
