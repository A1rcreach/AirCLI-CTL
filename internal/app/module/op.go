package module

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Effect is what an operation does to state.
type Effect int

// Effects.
const (
	// Read changes nothing.
	Read Effect = iota + 1
	// Local writes only the module's own bookkeeping tables (no host
	// effect): audited and serialized by the store, not journaled.
	Local
	// Journaled writes run as a journal operation of the op's name: they
	// are serialized and recoverable after a crash.
	Journaled
)

func (e Effect) String() string {
	switch e {
	case Read:
		return "read"
	case Local:
		return "local"
	case Journaled:
		return "journaled"
	}
	return "invalid"
}

// Write reports whether the effect mutates state.
func (e Effect) Write() bool { return e == Local || e == Journaled }

// HostWriteCap is the capability handle provisioned by the dispatcher for
// Journaled (host-write) operations. Read and Local (bookkeeping) operations
// never receive one.
type HostWriteCap struct {
	scope   journal.Scope[struct{}]
	op      api.Op
	uid     uint32
	setOpID func(string)
	used    bool
}

// Used reports whether Begin or BeginKeyed was invoked on this capability handle.
func (h *HostWriteCap) Used() bool { return h != nil && h.used }

// HostWriteFactory constructs a request-scoped HostWriteCap for one Journaled
// operation dispatch.
type HostWriteFactory func(op api.Op, uid uint32, setOpID func(string)) *HostWriteCap

// NewHostWriteFactory binds a HostWriteFactory to journal j.
func NewHostWriteFactory(j *journal.Journal) HostWriteFactory {
	if j == nil {
		return nil
	}
	sc := journal.NewScope(j, func(port.Tx) struct{} { return struct{}{} })
	return func(op api.Op, uid uint32, setOpID func(string)) *HostWriteCap {
		return &HostWriteCap{scope: sc, op: op, uid: uid, setOpID: setOpID}
	}
}

// Begin starts a journal operation under the dispatched op's name and records
// its OpID on the Call automatically.
func (h *HostWriteCap) Begin(ctx context.Context, subject string, plan any) (*journal.Op, error) {
	op, err := h.scope.Begin(ctx, string(h.op), subject, h.uid, plan, nil)
	if err != nil {
		return nil, err
	}
	h.used = true
	if h.setOpID != nil {
		h.setOpID(op.ID())
	}
	return op, nil
}

// BeginKeyed starts an idempotency-keyed journal operation under the
// dispatched op's name and records its OpID on the Call automatically.
func (h *HostWriteCap) BeginKeyed(ctx context.Context, key, subject string, plan any) (*journal.Op, *port.Operation, error) {
	op, prior, err := h.scope.BeginKeyed(ctx, key, string(h.op), subject, h.uid, plan, nil)
	if err != nil {
		return nil, nil, err
	}
	h.used = true
	if op != nil && h.setOpID != nil {
		h.setOpID(op.ID())
	}
	return op, prior, nil
}

// HostWriteHandler is a handler that requires a dispatcher-provisioned
// HostWriteCap (compile-time enforced for Journaled operations).
type HostWriteHandler func(c *Call, hw *HostWriteCap) (any, error)

// HostWriteOp declares a Journaled host-write operation whose handler
// receives a non-nil HostWriteCap provisioned by the dispatcher.
func HostWriteOp(op api.Op, meta access.OpMeta, recover journal.Recoverer, res ResourceLoader, h HostWriteHandler) OpDef {
	return OpDef{
		Op:       op,
		Meta:     meta,
		Effect:   Journaled,
		Recover:  recover,
		Resource: res,
		Handler: func(c *Call) (any, error) {
			if c.HostWrite == nil {
				return nil, fault.User(fault.Internal, "err.detail.internal", nil, "journaled operation %s invoked without HostWrite capability", op)
			}
			return h(c, c.HostWrite)
		},
	}
}

// ReadOp declares a Read operation (receives no HostWrite capability).
func ReadOp(op api.Op, meta access.OpMeta, res ResourceLoader, h Handler) OpDef {
	return OpDef{Op: op, Meta: meta, Effect: Read, Resource: res, Handler: h}
}

// BookkeepingOp declares a Local bookkeeping write operation (receives no
// HostWrite capability).
func BookkeepingOp(op api.Op, meta access.OpMeta, res ResourceLoader, h Handler) OpDef {
	return OpDef{Op: op, Meta: meta, Effect: Local, Resource: res, Handler: h}
}

// OpDef is one row of a module's operation table: the single place an
// operation's name, policy class, effect, resource loader, handler and
// (for journaled ops) crash recovery are declared. The API surface, the
// policy classes and the CLI are checked against these tables.
type OpDef struct {
	Op     api.Op
	Meta   access.OpMeta
	Effect Effect
	// Recover decides an unfinished operation at daemon start (journaled
	// ops only; the zero value rolls back).
	Recover  journal.Recoverer
	Resource ResourceLoader
	Handler  Handler
}
