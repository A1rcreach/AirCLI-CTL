package port

// Pending is the business change a request commits once its plan is
// committed (plan_pending): written before the plan is sent, applied and
// deleted in one transaction after it; a control service that stopped in
// between applies or drops it after a restart, by what plan.query says.
type Pending struct {
	RequestID string
	Kind      string // the module that applies it (control/app/machine Finisher)
	Data      []byte // the module's own encoding of the change
	CreatedAt int64
}

// PendingRepo stores pending changes. Owned by control/app/machine.
type PendingRepo interface {
	PutPending(p Pending) error
	GetPending(requestID string) (Pending, error)
	DeletePending(requestID string) error
}
