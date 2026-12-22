package plan

import (
	"context"
	"fmt"
	"regexp"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// Runtimes is the machine module for a runtime itself: runtime.start
// (Target = the runtime kind) starts a runtime that is installed but
// stopped, records its stop as the undo and fails the plan unless the
// runtime is ready afterwards. A runtime already ready is left alone.
type Runtimes struct {
	Backends spi.Backends
}

const undoRuntimeStop = "plan.runtime.stop"

var runtimeName = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}$`)

func (r *Runtimes) Intents() []api.Intent { return []api.Intent{api.IntentRuntimeStart} }

// Check is the static floor: a runtime name, no expect, no payload.
func (r *Runtimes) Check(s api.Step) error {
	if !runtimeName.MatchString(s.Target) {
		return fault.User(fault.Invalid, "err.detail.plan.invalid_runtime", map[string]string{"runtime": s.Target}, "invalid runtime %q", s.Target)
	}
	if s.Expect != "" || len(s.Payload) > 0 {
		return fault.User(fault.Invalid, "err.detail.plan.runtime_step_empty", nil, "a runtime step carries no expect and no payload")
	}
	return nil
}

func (r *Runtimes) starter(kind spi.RuntimeKind) (spi.Backend, spi.Starter, error) {
	b, err := r.Backends.For(kind)
	if err != nil {
		return nil, nil, err
	}
	st, ok := b.(spi.Starter)
	if !ok {
		return nil, nil, fault.User(fault.Unsupported, "err.detail.plan.runtime_started_aircreach", map[string]string{"value": fmt.Sprint(kind)}, "the %s runtime cannot be started by AirCreach", kind)
	}
	return b, st, nil
}

// Run starts the runtime when it is stopped.
func (r *Runtimes) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	kind := spi.RuntimeKind(s.Target)
	b, st, err := r.starter(kind)
	if err != nil {
		return nil, err
	}
	switch p := b.Probe(ctx); p.State {
	case spi.RuntimeReady:
		return nil, nil
	case spi.RuntimeStopped:
	default:
		return nil, fault.User(fault.Unsupported, "err.detail.plan.runtime_stopped_runtime_started", map[string]string{"value": string(kind), "state": p.State}, "the %s runtime is %s (%s); only a stopped runtime can be started", kind, p.State, p.Reason.Key)
	}
	if err := op.Undo(ctx, journal.NewStep(undoRuntimeStop, kind)); err != nil {
		return nil, err
	}
	if err := st.Start(ctx); err != nil {
		return nil, err
	}
	if p := b.Probe(ctx); p.State != spi.RuntimeReady {
		return nil, fault.User(fault.ServiceFailed, "err.detail.plan.runtime_start", map[string]string{"value": string(kind), "state": p.State}, "the %s runtime is %s after start: %s", kind, p.State, p.Reason.Key)
	}
	return nil, nil
}

// RegisterCompensators registers the undo: stop the runtime again.
func (r *Runtimes) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoRuntimeStop, func(ctx context.Context, kind spi.RuntimeKind) error {
		_, st, err := r.starter(kind)
		if err != nil {
			return err
		}
		return st.Stop(ctx)
	})
}
