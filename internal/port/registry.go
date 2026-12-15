package port

import "github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"

// RegistryRepo stores the host agent's service registrations (services) and
// keeps the secret bindings of their credentials in step (a reference to
// a secret that does not exist is ErrNotFound). Owned by app/registry.
type RegistryRepo interface {
	Registration(name string) (machine.Service, error)
	Registrations() ([]machine.Service, error)
	PutRegistration(s machine.Service) error
	DeleteRegistration(name string) error
}
