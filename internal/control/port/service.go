package port

import "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"

// ServiceRepo stores service records (services) and the privilege
// approvals bound to them (approvals). Owned by control/app/service.
type ServiceRepo interface {
	GetService(name string) (service.Record, error)
	ListServices() ([]service.Record, error)
	// PutService inserts (expect=0) or compare-and-swaps (expect=current
	// revision); the stored revision becomes expect+1.
	PutService(r service.Record, expect int64) error
	// DeleteService deletes the record and its approvals.
	DeleteService(name string, expect int64) error
	// Approvals returns the approvals of a service (empty when none).
	Approvals(name string) (service.Approvals, error)
	PutApproval(a service.Approval) error
	DeleteApproval(svc, kind string) error
}
