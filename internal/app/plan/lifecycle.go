package plan

import (
	"context"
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

func refuseAPI(t api.Text, format string, a ...any) error {
	if t.Key == "" {
		return fault.User(fault.Unsupported, "err.detail.unsupported", nil, format, a...)
	}
	return fault.User(fault.Unsupported, t.Key, t.Args, format, a...)
}

func refuseSPI(t spi.Text, format string, a ...any) error {
	return refuseAPI(api.Text{Key: t.Key, Args: t.Args}, format, a...)
}

// Lifecycle is the machine module for a registered service's lifecycle:
// service.start, service.stop, service.restart, service.reload,
// service.enable and service.disable (Target = the service, Expect = the
// identity of its runtime object: a container's ID, a workload's UID, "" for a systemd
// unit). It refuses a step whose Expect is not the registration's
// identity, then acts through the service's runtime backend after
// checking the object supports the action now; a start or restart that leaves the service
// neither running nor starting fails the plan. Each step records the
// inverse action as its undo before acting (restart and reload have
// none). No service names a protected unit (service.register refuses
// it), so a lifecycle step never reaches airctl's own units.
type Lifecycle struct {
	Store    port.UnitOfWork[port.RegistryRepo]
	Backends spi.Backends
}

// undoAction is the journal kind of the undo of an action.
func undoAction(a spi.Action) string { return "plan.service." + string(a) }

// lifecycleAction maps an intent to its action.
var lifecycleAction = map[api.Intent]spi.Action{api.IntentServiceStart: spi.ActStart, api.IntentServiceStop: spi.ActStop,
	api.IntentServiceRestart: spi.ActRestart, api.IntentServiceReload: spi.ActReload, api.IntentServiceEnable: spi.ActEnable,
	api.IntentServiceDisable: spi.ActDisable}

// Intents names the intents the module performs.
func (l *Lifecycle) Intents() []api.Intent {
	return []api.Intent{api.IntentServiceStart, api.IntentServiceStop, api.IntentServiceRestart, api.IntentServiceReload,
		api.IntentServiceEnable, api.IntentServiceDisable}
}

// Check is the static floor of a lifecycle step: a valid service name,
// an Expect that is empty or a container ID, and no payload.
func (l *Lifecycle) Check(s api.Step) error {
	if err := validate.ServiceName(s.Target); err != nil {
		return err
	}
	if s.Expect != "" && validate.ContainerID(s.Expect) != nil && validate.UID(s.Expect) != nil {
		return fault.User(fault.Invalid, "err.detail.plan.lifecycle_expect", nil, "a service lifecycle step expects a container ID, a workload UID or nothing")
	}
	if len(s.Payload) > 0 {
		return fault.User(fault.Invalid, "err.detail.plan.lifecycle_payload", nil, "a service lifecycle step carries no payload")
	}
	return nil
}

// identity is what a lifecycle step expects of a registration: its
// container's ID or its workload's UID ("" for a systemd unit, whose
// state is not an owned object).
func identity(r machine.Ref) string {
	switch {
	case r.Docker != nil:
		return r.Docker.ID
	case r.Kube != nil:
		return r.Kube.UID
	}
	return ""
}

// Run checks the service supports the action now, records the undo,
// acts and verifies a start.
func (l *Lifecycle) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	a := lifecycleAction[s.Intent]
	reg, err := registered(ctx, l.Store, s.Target, string(s.Intent))
	if err != nil {
		return nil, err
	}
	if id := identity(reg.Ref); s.Expect != id {
		return nil, fault.User(fault.Conflict, "err.detail.service.service_machine_plan_expects", map[string]string{"service": fmt.Sprint(s.Target), "value": fmt.Sprint(id), "expects": fmt.Sprint(s.Expect)}, "service %s is %q on this machine, the plan expects %q", s.Target, id, s.Expect)
	}
	b, err := l.Backends.For(spi.RuntimeKind(reg.Ref.Kind))
	if err != nil {
		return nil, err
	}
	ref := module.BackendRef(reg.Ref)
	ob, err := b.Observe(ctx, ref)
	if err != nil {
		return nil, err
	}
	if c := b.Describe(ctx, ref, ob).Ops[a]; !c.OK {
		return nil, refuseSPI(c.Reason, "%s of service %s: %s", a, s.Target, c.Reason.Key)
	}
	if inv := spi.Inverse(a); inv != "" {
		if err := op.Undo(ctx, journal.NewStep(undoAction(inv), ref)); err != nil {
			return nil, err
		}
	}
	if err := b.Act(ctx, ref, a); err != nil {
		return nil, err
	}
	if a == spi.ActStart || a == spi.ActRestart {
		return nil, l.started(ctx, b, ref, s.Target)
	}
	return nil, nil
}

// started fails a start or restart that left the service neither running
// nor starting, so the plan rolls back (an install never commits a dead
// service).
func (l *Lifecycle) started(ctx context.Context, b spi.Backend, ref spi.Ref, name string) error {
	ob, err := b.Observe(ctx, ref)
	if err != nil {
		return err
	}
	if ph, why := module.Phase(ob); ph != machine.PhaseRunning && ph != machine.PhaseStarting {
		return fault.User(fault.ServiceFailed, "err.detail.service.is_after_start", map[string]string{"service": name, "value": string(ph)}, "service %s is %s after start %s", name, ph, why.Key)
	}
	return nil
}

// registered is the registered service a step of intent acts on.
func registered(ctx context.Context, store port.UnitOfWork[port.RegistryRepo], name, intent string) (machine.Service, error) {
	var r machine.Service
	err := store.Read(ctx, func(tx port.RegistryRepo) error {
		var err error
		r, err = tx.Registration(name)
		return err
	})
	if err != nil {
		return r, fault.User(fault.SafetyCheck, "err.detail.service.service_registered_register_same_plan", map[string]string{"service": fmt.Sprint(name), "value": fmt.Sprint(intent)}, "service %s is not registered; register it in the same plan before %s", name, intent)
	}
	return r, nil
}

// RegisterCompensators registers the undo kinds with j: each acts on the
// runtime reference it recorded.
func (l *Lifecycle) RegisterCompensators(j *journal.Journal) {
	for _, a := range spi.Actions {
		if spi.Inverse(a) == "" {
			continue
		}
		journal.Compensate(j, undoAction(a), func(ctx context.Context, ref spi.Ref) error {
			b, err := l.Backends.For(ref.Kind)
			if err != nil {
				return err
			}
			return b.Act(ctx, ref, a)
		})
	}
}
