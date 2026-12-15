package port

import "github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"

// OwnedRepo stores the machine objects the host agent wrote, by path. Owned
// by app/owned; plan.apply commits it in the operation's transaction.
type OwnedRepo interface {
	// ListOwned returns every owned object sorted by path.
	ListOwned() ([]machine.Owned, error)
	// GetOwned is ErrNotFound for a path the host agent does not own.
	GetOwned(path string) (machine.Owned, error)
	// PutOwned records what was written (its drift cleared).
	PutOwned(o machine.Owned, at int64) error
	// ForgetOwned drops a path; forgetting an unknown path is no error.
	ForgetOwned(path string) error
	// SetOwnedDrift records the drift found (since: first found).
	SetOwnedDrift(path string, d machine.Drift, since int64) error
}
