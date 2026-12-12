package plan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// DropIns executes unit.dropin.apply and unit.dropin.remove: airctl's
// drop-in (<unit>.d/50-airctl.conf) of a service unit, rendered by the CTL
// service and held to the floor of domain/machine before it is written.
type DropIns struct {
	Files     port.Files
	UnitFiles port.UnitFiles
	Units     port.UnitControl
	Root      string // the managed root an ExecStart program may live under
	Protected []string
}

const undoDaemonReload = "plan.unit.daemon-reload"

func (d *DropIns) Intents() []api.Intent {
	return []api.Intent{api.IntentUnitDropinApply, api.IntentUnitDropinRemove}
}

func dropIn(s api.Step) (api.UnitDropin, error) {
	var p api.UnitDropin
	dec := json.NewDecoder(bytes.NewReader(s.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("payload: %w", err)
	}
	return p, nil
}

// Check: a valid, unprotected .service unit; apply carries a drop-in that
// passes the floor, remove carries nothing.
func (d *DropIns) Check(s api.Step) error {
	if err := validate.UnitName(s.Target); err != nil {
		return err
	}
	if path.Ext(s.Target) != ".service" {
		return fmt.Errorf("drop-ins are only written for .service units")
	}
	if slices.Contains(d.Protected, s.Target) {
		return fmt.Errorf("unit %s is protected", s.Target)
	}
	if s.Expect != "" {
		return fmt.Errorf("expected digests are not checked yet")
	}
	if s.Intent == api.IntentUnitDropinRemove {
		if len(s.Payload) != 0 {
			return fmt.Errorf("%s takes no payload", s.Intent)
		}
		return nil
	}
	p, err := dropIn(s)
	if err != nil {
		return err
	}
	return machine.CheckDropIn(p.Content, d.Root)
}

// Run backs the drop-in up, writes (or removes) it and reloads systemd.
// The undo is a daemon-reload recorded before the file restore, so the
// reverse replay restores the file first and reloads after.
func (d *DropIns) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	file := d.UnitFiles.DropInPath(s.Target)
	restore, err := op.BackupFile(file)
	if err != nil {
		return nil, err
	}
	if err := op.Undo(ctx, journal.NewStep(undoDaemonReload, ""), restore); err != nil {
		return nil, err
	}
	obj := machine.Removed(machine.KindDropIn, file)
	if s.Intent == api.IntentUnitDropinRemove {
		if err := d.Files.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else {
		p, err := dropIn(s)
		if err != nil {
			return nil, err
		}
		if err := d.UnitFiles.Write(s.Target, []byte(p.Content), false); err != nil {
			return nil, err
		}
		obj = machine.Wrote(machine.KindDropIn, file, serviceOf(s.Target), []byte(p.Content))
	}
	return []machine.Owned{obj}, d.Units.DaemonReload(ctx)
}

// serviceOf is the service a unit belongs to: its name without .service.
func serviceOf(unit string) string { return strings.TrimSuffix(unit, ".service") }

func (d *DropIns) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoDaemonReload, func(ctx context.Context, _ string) error { return d.Units.DaemonReload(ctx) })
}
