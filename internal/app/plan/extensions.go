package plan

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Extensions is the machine module for the extension writes: service.ext
// (payload api.ExtStep: the runtime, the extension, its params; Target =
// the service, or the runtime for a runtime-scope extension; Expect = the
// service object's identity). The floor: the extension is a write of the
// operation contract (api.Extensions) that is not a long task, its params
// decode into its type; a service-scope one acts on the registered
// service's object, which must still be the one the plan expects and for
// which the backend describes it possible now; a runtime-scope one needs
// the runtime ready. The undo the backend computes is recorded before the
// act; an act that replaced the object (created, recreated, removed)
// moves the registration to what it names now, its old registration
// recorded as undo first. A final extension is irreversible: its plan
// holds it alone and recovery asks the backend whether it took effect.
type Extensions struct {
	Store    port.UnitOfWork[port.RegistryRepo]
	Backends spi.Backends
}

// undoExt is the undo kind of the backend's undo of an act (a
// registration an act moved is put back with the registration step's
// undo, undoRegistration).
const undoExt = "plan.ext.undo"

// extUndo is the backend's undo of one act on the object Ref (nil for a
// runtime-scope extension).
type extUndo struct {
	Runtime string          `json:"runtime"`
	Ref     *spi.Ref        `json:"ref,omitempty"`
	Name    string          `json:"name"`
	Undo    json.RawMessage `json:"undo"`
}

func (x *Extensions) Intents() []api.Intent { return []api.Intent{api.IntentServiceExt} }

// extOf reads a step's descriptor and payload.
func extOf(s api.Step) (api.ExtDescriptor, api.ExtStep, error) {
	var p api.ExtStep
	if err := decodeStrict(s.Payload, &p); err != nil {
		return api.ExtDescriptor{}, p, fmt.Errorf("service.ext: %w", err)
	}
	d, ok := api.Extension(p.Runtime, p.Name)
	switch {
	case !ok:
		return d, p, fmt.Errorf("%s has no extension %q", p.Runtime, p.Name)
	case !d.Write() || d.Long:
		return d, p, fmt.Errorf("%s %s is not a plan step (a read or a long task)", p.Runtime, p.Name)
	}
	return d, p, nil
}

// Check is the static floor: a write extension of the contract, params
// of its type (a service's own name in them is the Target), the service
// and its identity, or the runtime as Target and no Expect.
func (x *Extensions) Check(s api.Step) error {
	d, p, err := extOf(s)
	if err != nil {
		return err
	}
	if err := module.ExtParams(d, p.Params); err != nil {
		return err
	}
	if d.Scope == api.ExtScopeRuntime {
		if s.Target != p.Runtime || s.Expect != "" {
			return fmt.Errorf("a runtime extension names its runtime as target and expects nothing")
		}
		return nil
	}
	if err := validate.ServiceName(s.Target); err != nil {
		return err
	}
	if s.Expect != "" && validate.ContainerID(s.Expect) != nil && validate.UID(s.Expect) != nil {
		return fmt.Errorf("a service extension expects a container ID, a workload UID or nothing")
	}
	var named struct {
		Name *string `json:"name"`
	}
	if json.Unmarshal(p.Params, &named) == nil && named.Name != nil && *named.Name != s.Target {
		return fmt.Errorf("the params name service %s, the step %s", *named.Name, s.Target)
	}
	return nil
}

// Irreversible: a final extension.
func (x *Extensions) Irreversible(s api.Step) bool {
	d, _, err := extOf(s)
	return err == nil && d.Undo == api.UndoFinal
}

// Done asks the backend whether a final extension took effect.
func (x *Extensions) Done(ctx context.Context, s api.Step) (bool, error) {
	d, p, err := extOf(s)
	if err != nil {
		return false, err
	}
	ex, ref, _, err := x.target(ctx, d, s)
	if err != nil {
		return false, err
	}
	return ex.ExtDone(ctx, ref, d.Name, p.Params)
}

// target is the backend and the object of a step (nil for a runtime
// extension) with the registration it came from.
func (x *Extensions) target(ctx context.Context, d api.ExtDescriptor, s api.Step) (spi.Extension, *spi.Ref, machine.Service, error) {
	b, err := x.Backends.For(spi.RuntimeKind(d.Runtime))
	if err != nil {
		return nil, nil, machine.Service{}, err
	}
	ex, ok := b.(spi.Extension)
	if !ok {
		return nil, nil, machine.Service{}, fault.New(fault.Unsupported, "runtime %s has no extensions", d.Runtime)
	}
	if d.Scope == api.ExtScopeRuntime {
		return ex, nil, machine.Service{}, nil
	}
	reg, err := registered(ctx, x.Store, s.Target, string(s.Intent))
	if err != nil {
		return nil, nil, reg, err
	}
	if reg.Ref.Kind != d.Runtime {
		return nil, nil, reg, fault.New(fault.Invalid, "service %s is a %s service, not %s", s.Target, reg.Ref.Kind, d.Runtime)
	}
	ref := module.BackendRef(reg.Ref)
	return ex, &ref, reg, nil
}

// Run checks the extension is possible now, records its undo, acts and
// moves the registration to the object the act left.
func (x *Extensions) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	d, p, err := extOf(s)
	if err != nil {
		return nil, err
	}
	ex, ref, reg, err := x.target(ctx, d, s)
	if err != nil {
		return nil, err
	}
	b, _ := x.Backends.For(spi.RuntimeKind(d.Runtime))
	if ref != nil {
		if id := identity(reg.Ref); s.Expect != id {
			return nil, fault.New(fault.Conflict, "service %s is %q on this machine, the plan expects %q", s.Target, id, s.Expect)
		}
		ob, err := b.Observe(ctx, *ref)
		if err != nil {
			return nil, err
		}
		if sup := b.Describe(ctx, *ref, ob).Ext[d.Name]; !sup.OK {
			return nil, fault.New(fault.Unsupported, "%s of service %s: %s", d.Name, s.Target, sup.Reason)
		}
	} else if st := b.Probe(ctx); st.State != spi.RuntimeReady {
		return nil, fault.New(fault.Unsupported, "runtime %s is %s: %s", d.Runtime, st.State, st.Reason)
	} else if why, off := st.Unsupported[d.Name]; off {
		return nil, fault.New(fault.Unsupported, "%s of runtime %s: %s", d.Name, d.Runtime, why)
	}
	undo, err := ex.ExtUndoOf(ctx, ref, d.Name, p.Params)
	if err != nil {
		return nil, err
	}
	if undo != nil {
		if err := op.Undo(ctx, journal.NewStep(undoExt, extUndo{Runtime: d.Runtime, Ref: ref, Name: d.Name, Undo: undo})); err != nil {
			return nil, err
		}
	}
	now, err := ex.ExtAct(ctx, ref, d.Name, p.Params)
	if err != nil || now == nil || ref == nil {
		return nil, err
	}
	next := reg
	next.Ref = module.DomainRef(module.SPIWireRef(*now))
	if err := op.Undo(ctx, journal.NewStep(undoRegistration, previous{Was: reg})); err != nil {
		return nil, err
	}
	return nil, x.Store.Write(ctx, func(tx port.RegistryRepo) error { return tx.PutRegistration(next) })
}

// RegisterCompensators registers the undo kinds with j.
func (x *Extensions) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoExt, func(ctx context.Context, u extUndo) error {
		b, err := x.Backends.For(spi.RuntimeKind(u.Runtime))
		if err != nil {
			return err
		}
		ex, ok := b.(spi.Extension)
		if !ok {
			return fault.New(fault.Unsupported, "runtime %s has no extensions", u.Runtime)
		}
		return ex.ExtUndo(ctx, u.Ref, u.Name, u.Undo)
	})
}
