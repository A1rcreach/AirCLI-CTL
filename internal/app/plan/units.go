package plan

import (
	"context"
	"fmt"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Units is the machine module for unit state: unit.start, unit.stop,
// unit.restart, unit.enable and unit.disable; a start or restart that
// leaves the unit not running fails the plan. Each step records its
// opposite as the undo before acting; a restart has none (nothing to
// return to). Protected units (the daemon's and the CTL service's own)
// are refused by the safety floor.
type Units struct {
	Units     port.UnitControl
	Protected []string
}

// Undo kinds of the unit machine module.
const (
	undoUnitStart   = "plan.unit.start"
	undoUnitStop    = "plan.unit.stop"
	undoUnitEnable  = "plan.unit.enable"
	undoUnitDisable = "plan.unit.disable"
)

// Intents names the intents the module performs.
func (u *Units) Intents() []api.Intent {
	return []api.Intent{api.IntentUnitStart, api.IntentUnitStop, api.IntentUnitRestart, api.IntentUnitEnable, api.IntentUnitDisable}
}

// Check is the safety floor of a unit step: a valid unit name, not a
// protected unit, no expected digest (a unit's state is not an owned
// object) and no payload.
func (u *Units) Check(s api.Step) error {
	if err := validate.UnitName(s.Target); err != nil {
		return err
	}
	if slices.Contains(u.Protected, s.Target) {
		return fmt.Errorf("%s is protected", s.Target)
	}
	if s.Expect != "" || len(s.Payload) > 0 {
		return fmt.Errorf("a unit step carries no expect and no payload")
	}
	return nil
}

// Run records the undo, then acts.
func (u *Units) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	undo := map[api.Intent]string{api.IntentUnitStart: undoUnitStop, api.IntentUnitStop: undoUnitStart,
		api.IntentUnitEnable: undoUnitDisable, api.IntentUnitDisable: undoUnitEnable}[s.Intent]
	if undo != "" {
		if err := op.Undo(ctx, journal.NewStep(undo, s.Target)); err != nil {
			return nil, err
		}
	}
	if err := u.act(ctx, s.Intent, s.Target); err != nil {
		return nil, err
	}
	if s.Intent == api.IntentUnitStart || s.Intent == api.IntentUnitRestart {
		return nil, u.running(ctx, s.Target)
	}
	return nil, nil
}

// running fails a start or restart that left the unit not running, so
// the plan rolls back (an install never commits a dead service).
func (u *Units) running(ctx context.Context, unit string) error {
	st, err := u.Units.Status(ctx, unit)
	if err != nil {
		return err
	}
	if st.ActiveState != "active" && st.ActiveState != "activating" && st.ActiveState != "reloading" {
		return fault.New(fault.Unit, "unit %s is %s/%s after start", unit, st.ActiveState, st.SubState)
	}
	return nil
}

func (u *Units) act(ctx context.Context, i api.Intent, unit string) error {
	var err error
	switch i {
	case api.IntentUnitStart:
		_, err = u.Units.Start(ctx, unit)
	case api.IntentUnitStop:
		_, err = u.Units.Stop(ctx, unit)
	case api.IntentUnitRestart:
		_, err = u.Units.Restart(ctx, unit)
	case api.IntentUnitEnable:
		err = u.Units.Enable(ctx, unit)
	case api.IntentUnitDisable:
		err = u.Units.Disable(ctx, unit)
	}
	return err
}

// RegisterCompensators registers the unit undo kinds with j.
func (u *Units) RegisterCompensators(j *journal.Journal) {
	for kind, i := range map[string]api.Intent{undoUnitStart: api.IntentUnitStart, undoUnitStop: api.IntentUnitStop,
		undoUnitEnable: api.IntentUnitEnable, undoUnitDisable: api.IntentUnitDisable} {
		journal.Compensate(j, kind, func(ctx context.Context, unit string) error { return u.act(ctx, i, unit) })
	}
}
