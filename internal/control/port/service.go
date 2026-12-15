package port

import "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"

// ServiceRepo stores service records (services) and the privilege
// grants bound to them (grants). Owned by control/app/service.
type ServiceRepo interface {
	GetService(name string) (service.Record, error)
	ListServices() ([]service.Record, error)
	// PutService inserts (expect=0) or compare-and-swaps (expect=current
	// revision); the stored revision becomes expect+1.
	PutService(r service.Record, expect int64) error
	// DeleteService deletes the record and its grants.
	DeleteService(name string, expect int64) error
	// Grants returns the grants of a service (empty when none).
	Grants(name string) (service.Grants, error)
	PutGrant(a service.Grant) error
	DeleteGrant(svc, kind string) error
}
