// Package registry is the read side of the host agent's service
// registrations (written by the service.register / service.forget plan
// steps, app/plan): the monitor, the observer and the unit watcher read
// the machine facts of services from it.
package registry

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Contract declares the read side to the composition root.
var Contract = module.Contract{Module: "registry", Provides: []module.Name{"service.registry"}}

// Registry reads registrations.
type Registry struct {
	Store port.Reader[port.RegistryRepo]
}

// All returns every registration, by name.
func (r *Registry) All(ctx context.Context) ([]machine.Service, error) {
	var out []machine.Service
	err := r.Store.Read(ctx, func(tx port.RegistryRepo) error {
		var err error
		out, err = tx.Registrations()
		return err
	})
	return out, err
}

// Get returns one registration (fault.NotFound when there is none).
func (r *Registry) Get(ctx context.Context, name string) (machine.Service, error) {
	var s machine.Service
	err := r.Store.Read(ctx, func(tx port.RegistryRepo) error {
		var err error
		s, err = tx.Registration(name)
		return err
	})
	if errors.Is(err, fault.NotFound) {
		return s, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "service", "name": fmt.Sprint(name)}, "service %s is not registered", name)
	}
	return s, err
}

// Resource names a service as an access target; the control service decides
// on the facts of its own record.
func (r *Registry) Resource(_ context.Context, name string) (access.Resource, error) {
	if err := validate.ServiceName(name); err != nil {
		return access.Resource{}, err
	}
	return access.Resource{Kind: access.Service, Name: name}, nil
}

// WatchedUnits returns the systemd units carrying airctl's artifact or
// adopted or registered (for the unit watcher).
func (r *Registry) WatchedUnits(ctx context.Context) ([]string, error) {
	all, err := r.All(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range all {
		if s.Ref.Kind == runtimes.Systemd && (s.Installed || s.Origin != runtimes.OriginManaged) {
			out = append(out, s.Ref.Unit())
		}
	}
	sort.Strings(out)
	return out, nil
}
