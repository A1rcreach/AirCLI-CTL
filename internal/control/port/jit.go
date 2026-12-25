package port

import "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/jit"

// JITRepo persists time-bounded JIT privilege escalation grants.
type JITRepo interface {
	JITGrantGet(id string) (jit.Grant, bool, error)
	JITGrantPut(g jit.Grant) error
	JITGrantList(nodeID string) ([]jit.Grant, error)
	JITGrantExpired(now int64) ([]jit.Grant, error)
	// JITGrantNeedsReconcile returns grants in pending/revoking states as well
	// as active grants whose expires_at <= now.
	JITGrantNeedsReconcile(now int64) ([]jit.Grant, error)
}
