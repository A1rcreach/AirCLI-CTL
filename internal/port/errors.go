package port

import (
	"errors"
)

// Errors shared by ports.
var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
	// ErrUnsupported: the backend lacks the capability (mapped to
	// AIR-UNSUPPORTED).
	ErrUnsupported = errors.New("not supported by this backend")
)
