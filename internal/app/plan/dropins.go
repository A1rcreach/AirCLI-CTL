package plan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// DropIns executes unit.dropin.apply and unit.dropin.remove: airctl's
// drop-in (<unit>.d/50-airctl.conf) of a service unit, rendered by the control
// service and held to the floor of domain/machine before it is written.
//
// The floor of apply does not trust the CTL beyond the drop-in text: the
// unit must belong to a registered service whose run account the drop-in
// names; only a privileged service (Privileged, by its registered name)
// may run as root; a drop-in that runs with an exception (another account
// than ops, root, relaxed hardening) needs a sealed program chain and a
// root-owned, non-group/other-writable service directory; the drop-in is
// verified on top of the fragment it extends and the unit must load after
// the reload.
type DropIns struct {
	Files     spi.Files
	UnitFiles spi.UnitFiles
	Units     spi.UnitControl
	Store     port.UnitOfWork[port.RegistryRepo]
	Root      string // the install root an ExecStart program may live under
	// Roots places an exception service's directory (its floor).
	Roots     port.RootCatalog
	OpsUser   string
	OpsGroup  string
	Protected []string
	// Privileged names the services whose drop-in may run them as root
	// (the host agent configuration's privileged_services).
	Privileged []string
}

const (
	undoDaemonReload = "plan.unit.daemon-reload"
	undoDropInDir    = "plan.unit.dropin-dir"
)

func (d *DropIns) Intents() []api.Intent {
	return []api.Intent{api.IntentUnitDropinApply, api.IntentUnitDropinRemove}
}

func dropIn(s api.Step) (api.UnitDropin, error) {
	var p api.UnitDropin
	dec := json.NewDecoder(bytes.NewReader(s.Payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fault.User(fault.Invalid, "err.detail.plan.payload", nil, "payload: %v", err)
	}
	return p, nil
}

// Check: a valid, unprotected .service unit; apply carries a drop-in that
// passes the text floor, remove carries nothing. Check has no registry:
// it pre-checks root against the service the unit is named after, and
// Run decides by the registered service of the unit.
func (d *DropIns) Check(s api.Step) error {
	if err := validate.UnitName(s.Target); err != nil {
		return err
	}
	if path.Ext(s.Target) != ".service" {
		return fault.User(fault.SafetyCheck, "err.detail.plan.dropin_service_only", nil, "drop-ins are only written for .service units")
	}
	if slices.Contains(d.Protected, s.Target) {
		return fault.User(fault.SafetyCheck, "err.detail.plan.unit_protected", map[string]string{"unit": s.Target}, "unit %s is protected", s.Target)
	}
	if s.Intent == api.IntentUnitDropinRemove {
		if len(s.Payload) != 0 {
			return fault.User(fault.Invalid, "err.detail.plan.intent_no_payload", map[string]string{"intent": string(s.Intent)}, "%s takes no payload", s.Intent)
		}
		return nil
	}
	p, err := dropIn(s)
	if err != nil {
		return err
	}
	_, err = machine.CheckDropIn(p.Content, d.Root, slices.Contains(d.Privileged, serviceOf(s.Target)))
	return err
}

// Run checks the expected digest of the current drop-in ("" = none),
// backs the drop-in and the base unit up, writes (or removes) them,
// reloads systemd and checks the unit loaded. The undo is a daemon-reload
// recorded before the file restores, so the reverse replay restores the
// files first and reloads after.
func (d *DropIns) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	file := d.UnitFiles.DropInPath(s.Target)
	cur, _, err := d.UnitFiles.Read(s.Target)
	if err != nil && !errors.Is(err, fault.NotFound) {
		return nil, err
	}
	digest := ""
	if cur != nil {
		digest = sha256hex.Sum(cur)
	}
	if digest != s.Expect {
		return nil, fault.User(fault.Conflict, "err.detail.plan.drop_changed_since_plan_made_sha256", map[string]string{"unit": fmt.Sprint(s.Target), "digest": fmt.Sprint(short(digest)), "expected": fmt.Sprint(short(s.Expect))}, "drop-in of %s changed since the plan was made (sha256 %q, expected %q)", s.Target, short(digest), short(s.Expect))
	}
	var run machine.Run
	var base bool
	var fragment string
	var p api.UnitDropin
	regName := serviceOf(s.Target)
	if s.Intent == api.IntentUnitDropinApply {
		if p, err = dropIn(s); err != nil {
			return nil, err
		}
		reg, err := d.registration(ctx, s.Target)
		if err != nil {
			return nil, err
		}
		regName = reg.Name
		if run, err = machine.CheckDropIn(p.Content, d.Root, slices.Contains(d.Privileged, reg.Name)); err != nil {
			return nil, err
		}
		if err := d.floor(ctx, s.Target, reg, run); err != nil {
			return nil, err
		}
		if fragment, base, err = d.fragment(ctx, s.Target); err != nil {
			return nil, err
		}
		if err := d.UnitFiles.Verify(ctx, s.Target, fragment, []byte(p.Content)); err != nil {
			return nil, fault.User(fault.Invalid, "err.detail.plan.drop_in_of_does_not_verify", map[string]string{"unit": fmt.Sprint(s.Target)}, "drop-in of %s does not verify: %v", s.Target, err)
		}
	}
	restore, err := op.BackupFile(file)
	if err != nil {
		return nil, err
	}
	restoreBase, err := op.BackupFile(path.Join(d.UnitFiles.Dir(), s.Target))
	if err != nil {
		return nil, err
	}
	// On remove, replayed in reverse: restore the <unit>.d directory first,
	// then the files, then the reload. On apply, only restore/remove files and reload.
	undoSteps := []journal.Step{journal.NewStep(undoDaemonReload, ""), restore, restoreBase}
	if s.Intent == api.IntentUnitDropinRemove {
		undoSteps = append(undoSteps, journal.NewStep(undoDropInDir, path.Dir(file)))
	}
	if err := op.Undo(ctx, undoSteps...); err != nil {
		return nil, err
	}
	if s.Intent == api.IntentUnitDropinRemove {
		if err := d.UnitFiles.Remove(s.Target); err != nil && !errors.Is(err, fault.NotFound) {
			return nil, err
		}
		return []machine.Owned{machine.Removed(machine.KindDropIn, file)}, d.Units.DaemonReload(ctx)
	}
	if err := d.UnitFiles.Write(s.Target, []byte(p.Content), base); err != nil {
		return nil, err
	}
	obj := machine.Wrote(machine.KindDropIn, file, regName, []byte(p.Content))
	if err := d.Units.DaemonReload(ctx); err != nil {
		return nil, err
	}
	st, err := d.Units.Status(ctx, s.Target)
	if err != nil {
		return nil, err
	}
	if st.LoadState != "loaded" {
		return nil, fault.User(fault.ServiceFailed, "err.detail.plan.unit_did_not_load", map[string]string{"unit": fmt.Sprint(s.Target), "value": fmt.Sprint(st.LoadState)}, "unit %s did not load (%s)", s.Target, st.LoadState)
	}
	return []machine.Owned{obj}, nil
}

// floor holds the drop-in to reg, the registration of the unit's service:
// the account it names is the registered one, and an exception (root
// included) runs only a sealed program from a root-owned service
// directory.
func (d *DropIns) floor(ctx context.Context, unit string, reg machine.Service, run machine.Run) error {
	if run.User != reg.RunUser || (reg.RunGroup != "" && run.Group != reg.RunGroup) {
		return fault.User(fault.SafetyCheck, "err.detail.plan.drop_runs_registration_says", map[string]string{"unit": fmt.Sprint(unit), "user": fmt.Sprint(run.User), "group": fmt.Sprint(run.Group), "want_user": fmt.Sprint(reg.RunUser), "want_group": fmt.Sprint(reg.RunGroup)}, "drop-in of %s runs as %s:%s, the registration says %s:%s", unit, run.User, run.Group, reg.RunUser, reg.RunGroup)
	}
	if !run.Exception(d.OpsUser, d.OpsGroup) {
		return nil
	}
	for _, prog := range []string{reg.Program, run.Program} {
		if prog == "" {
			continue
		}
		if err := d.Files.AssertSealedChain(prog); err != nil {
			return fault.User(fault.SafetyCheck, "err.detail.plan.exception_service_program_is_not_sealed", map[string]string{"service": fmt.Sprint(reg.Name)}, "exception service %s: program is not sealed: %v", reg.Name, err)
		}
	}
	roots, err := d.Roots.Catalog(ctx)
	if err != nil {
		return err
	}
	dir, err := roots.ServiceDir(reg.Home, reg.Group, reg.Name)
	if err != nil {
		return err
	}
	fi, err := d.Files.Stat(dir)
	if err != nil {
		return err
	}
	if fi.Mode&0o022 != 0 || fi.UID != 0 {
		return fault.User(fault.SafetyCheck, "err.detail.plan.exception_service_directory_must_be_root", map[string]string{"service": fmt.Sprint(reg.Name), "mode": fmt.Sprint(fi.Mode)}, "exception service %s: directory must be root-owned and not group/other writable (mode %o)", reg.Name, fi.Mode)
	}
	return nil
}

// registration is the registered, non-registration-only service of unit.
func (d *DropIns) registration(ctx context.Context, unit string) (machine.Service, error) {
	var regs []machine.Service
	if err := d.Store.Read(ctx, func(tx port.RegistryRepo) error {
		var err error
		regs, err = tx.Registrations()
		return err
	}); err != nil {
		return machine.Service{}, err
	}
	for _, r := range regs {
		if r.Ref.Unit() == unit && r.HasDir() {
			return r, nil
		}
	}
	return machine.Service{}, fault.User(fault.SafetyCheck, "err.detail.plan.unit_belongs_registered_service_register_same", map[string]string{"unit": fmt.Sprint(unit)}, "unit %s belongs to no registered service; register it in the same plan before its drop-in", unit)
}

// fragment is the unit file the drop-in extends ("" with base = airctl
// writes its base unit: none exists, or it is the one in the unit
// directory).
func (d *DropIns) fragment(ctx context.Context, unit string) (string, bool, error) {
	st, err := d.Units.Status(ctx, unit)
	if errors.Is(err, fault.NotFound) || (err == nil && (st.LoadState == "not-found" || st.FragmentPath == "")) {
		return "", true, nil
	}
	if err != nil {
		return "", false, err
	}
	if st.FragmentPath == path.Join(d.UnitFiles.Dir(), unit) {
		return "", true, nil
	}
	return st.FragmentPath, false, nil
}

func short(digest string) string {
	if len(digest) > 12 {
		return digest[:12]
	}
	return digest
}

// serviceOf is the service a unit belongs to: its name without .service.
func serviceOf(unit string) string { return strings.TrimSuffix(unit, ".service") }

func (d *DropIns) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoDaemonReload, func(ctx context.Context, _ string) error { return d.Units.DaemonReload(ctx) })
	journal.Compensate(j, undoDropInDir, func(_ context.Context, dir string) error { return d.Files.EnsureDir(dir, 0o755, 0, 0) })
}
