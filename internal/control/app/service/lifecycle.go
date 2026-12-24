package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/unit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/secretref"
)

// render renders airctl's drop-in of a managed or adopted contract with
// the current version of every credential's secret (its file follows
// from secretref.VersionPath under the host agent's service secrets directory), and
// reports the version it delivers per credential.
func (m *Module) render(ctx context.Context, s svc.Spec) (unit.DropIn, map[string]int, error) {
	h, err := m.layout(ctx)
	if err != nil {
		return unit.DropIn{}, nil, err
	}
	dir, err := h.Roots.Dir(s)
	if err != nil {
		return unit.DropIn{}, nil, err
	}
	o := unit.Options{Dir: dir, CredExec: h.CredExec}
	delivered := map[string]int{}
	if len(s.Runtime.Systemd.Credentials) > 0 {
		o.CredentialPaths = map[string]string{}
		err := m.Store.Read(ctx, func(tx Repo) error {
			for _, c := range s.Runtime.Systemd.Credentials {
				ref, err := secretref.Parse(c.Ref)
				if err != nil {
					return err
				}
				meta, err := tx.GetSecret(ref.Name)
				if errors.Is(err, fault.NotFound) {
					return fault.User(fault.NotFound, "err.detail.service.credential_references_secret_which_does", map[string]string{"credential": fmt.Sprint(c.Name), "secret": fmt.Sprint(ref.Name)}, "credential %s references secret %s, which does not exist", c.Name, ref.Name)
				}
				if err != nil {
					return err
				}
				o.CredentialPaths[c.Name] = secretref.VersionPath(h.ServiceSecrets, ref, meta.Current)
				delivered[c.Name] = meta.Current
			}
			return nil
		})
		if err != nil {
			return unit.DropIn{}, nil, err
		}
	}
	art, err := unit.Render(s, o)
	return art, delivered, err
}

// observe reads the machine facts of one registered service.
func (m *Module) observe(ctx context.Context, name string, artifact bool) (api.ServiceObservation, error) {
	st, err := m.Machine.ServiceState(ctx, api.StateServiceParams{Names: []string{name}, Artifacts: artifact})
	if err != nil {
		return api.ServiceObservation{}, err
	}
	for _, o := range st.Services {
		if o.Name == name {
			if o.Error.Key != "" {
				return o, fault.User(fault.ServiceFailed, o.Error.Key, o.Error.Args, "service %s: %s", name, o.Error.Key)
			}
			return o, nil
		}
	}
	return api.ServiceObservation{}, fault.User(fault.NotFound, "err.detail.service.host_agent_registration_service", map[string]string{"service": fmt.Sprint(name)}, "the host agent has no registration of service %s", name)
}

// active: the service runs or is starting.
func active(o api.ServiceObservation) bool {
	return o.Phase == "running" || o.Phase == "starting"
}

func refuseAPI(t api.Text, format string, a ...any) error {
	if t.Key == "" {
		return fault.User(fault.Unsupported, "err.detail.unsupported", nil, format, a...)
	}
	return fault.User(fault.Unsupported, t.Key, t.Args, format, a...)
}

// capable refuses an action the service's observation says is not
// possible now (the runtime cannot, or not in this phase).
func capable(name, action string, o api.ServiceObservation) error {
	if c := o.Capabilities.Ops[action]; !c.OK {
		return refuseAPI(c.Reason, "%s of service %s: %s", action, name, c.Reason.Key)
	}
	return nil
}

// granted enforces the grants a contract needs: an exception (another
// run account, relaxed hardening) needs an grant bound to the current
// contract. The host agent's drop-in floor sees the exception in the drop-in
// itself and then checks the sealed program chain and the service
// directory.
func granted(rec svc.Record, apps svc.Grants, ops svc.Identity) error {
	s, name := rec.Spec, rec.Name()
	if s.Runtime.Systemd.Run.User != ops.User || s.Runtime.Systemd.Run.Group != ops.Group {
		has, valid := apps.Bound(svc.GrantRunAs, s)
		if !has {
			return fault.User(fault.Denied, "err.detail.service.service_runs_without_run_grant", map[string]string{"service": fmt.Sprint(name), "value": fmt.Sprint(s.Runtime.Systemd.Run.User), "other": fmt.Sprint(s.Runtime.Systemd.Run.Group)}, "service %s runs as %s:%s without a run-as grant", name, s.Runtime.Systemd.Run.User, s.Runtime.Systemd.Run.Group)
		}
		if !valid {
			return fault.User(fault.Denied, "err.detail.service.run_grant_match_current_contract_changed", map[string]string{"value": fmt.Sprint(name)}, "run-as grant of %s does not match the current contract (changed after grant); re-grant", name)
		}
	}
	if s.Runtime.Systemd.Unit.Hardening == svc.HardeningRelaxed {
		has, valid := apps.Bound(svc.GrantSandbox, s)
		if !has {
			return fault.User(fault.Denied, "err.detail.service.has_relaxed_hardening_without_a", map[string]string{"service": fmt.Sprint(name)}, "service %s has relaxed hardening without a sandbox grant", name)
		}
		if !valid {
			return fault.User(fault.Denied, "err.detail.service.sandbox_grant_match_current_contract_re", map[string]string{"value": fmt.Sprint(name)}, "sandbox grant of %s does not match the current contract; re-grant", name)
		}
	}
	return nil
}

// install writes airctl's drop-in, enables the unit and starts it (or
// restarts it when it runs) in one plan; the host agent rolls the whole plan
// back when the unit is not running afterwards.
func (m *Module) install(c module.TypedCall[api.NameParams]) (any, error) {
	name := c.Params.Name
	rec, apps, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := stale(c.Call, rec); err != nil {
		return nil, err
	}
	switch {
	case rec.Origin == svc.OriginRegistered:
		return nil, fault.User(fault.Conflict, "err.detail.service.service_registration_installed", map[string]string{"service": fmt.Sprint(name)}, "service %s is a registration and cannot be installed", name)
	case managedContainer(rec):
		if err := m.requireRecordHostCapabilityReady(c.Ctx, rec); err != nil {
			return nil, err
		}
		return m.installContainer(c.Call, rec)
	case !rec.Renders():
		return nil, fault.User(fault.Conflict, "err.detail.service.is_a_container_aircreach_install", map[string]string{"service": fmt.Sprint(name)}, "service %s is a container: AirCreach installs nothing on it", name)
	}
	if err := m.requireRecordHostCapabilityReady(c.Ctx, rec); err != nil {
		return nil, err
	}
	if err := safe(rec); err != nil {
		return nil, err
	}
	ops, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	if err := granted(rec, apps, ops); err != nil {
		return nil, err
	}
	art, delivered, err := m.render(c.Ctx, rec.Spec)
	if err != nil {
		return nil, err
	}
	before, err := m.observe(c.Ctx, name, false)
	if err != nil {
		return nil, err
	}
	if rec.Origin == svc.OriginManaged && !rec.Installed && before.Present && before.ArtifactDigest == "" {
		return nil, fault.User(fault.Conflict, "err.detail.service.unit_already_exists_admin_adopt", map[string]string{"unit": fmt.Sprint(art.Unit)}, "unit %s already exists; an admin can adopt it", art.Unit)
	}
	dropin, err := step(api.IntentUnitDropinApply, art.Unit, before.ArtifactDigest, api.UnitDropin{Content: art.Text})
	if err != nil {
		return nil, err
	}
	run := api.IntentServiceStart
	if active(before) {
		run = api.IntentServiceRestart
	}
	next := rec
	next.Installed = true
	next.ArtifactDigest = art.Digest
	next.Delivered = delivered
	next.Spec.Desired.State, next.Spec.Desired.Enabled = svc.RunRunning, svc.Bool(true)
	st, err := m.put(c.Call, next, rec.Revision, event{api.EventServiceInstalled, name, art.Unit}, nil,
		[]api.Step{dropin, {Intent: api.IntentServiceEnable, Target: name}, {Intent: run, Target: name}})
	if err != nil {
		return nil, err
	}
	after, _ := m.observe(c.Ctx, name, false)
	return result(st, api.Result("result.service.installed", "name", name, "unit", art.Unit, "phase", after.Phase)), nil
}

// lifecycleIntent is the machine intent of each lifecycle operation, and
// lifecycleEvent the event it publishes.
var lifecycleIntent = map[api.Op]api.Intent{
	api.OpServiceStart:   api.IntentServiceStart,
	api.OpServiceStop:    api.IntentServiceStop,
	api.OpServiceRestart: api.IntentServiceRestart,
	api.OpServiceReload:  api.IntentServiceReload,
	api.OpServiceEnable:  api.IntentServiceEnable,
	api.OpServiceDisable: api.IntentServiceDisable,
}

var lifecycleEvent = map[api.Op]string{
	api.OpServiceStart:   api.EventServiceStarted,
	api.OpServiceStop:    api.EventServiceStopped,
	api.OpServiceRestart: api.EventServiceRestarted,
	api.OpServiceReload:  api.EventServiceReloaded,
	api.OpServiceEnable:  api.EventServiceEnabled,
	api.OpServiceDisable: api.EventServiceDisabled,
}

// lifecycleRefusal is why the record itself rules out every lifecycle
// operation ("" = the runtime decides): a registration airctl never
// changes, a managed service not yet installed.
func lifecycleRefusal(rec svc.Record) api.Text {
	switch {
	case rec.Origin == svc.OriginRegistered:
		return api.Detail("err.detail.service.registered", "name", rec.Name())
	case rec.Origin == svc.OriginManaged && !rec.Installed:
		return api.Detail("err.detail.service.is_not_installed", "service", rec.Name())
	}
	return api.Text{}
}

func lifecycleError(rec svc.Record) error {
	switch {
	case rec.Origin == svc.OriginRegistered:
		return fault.User(fault.Conflict, "err.detail.service.registered", map[string]string{"name": rec.Name()}, "service %s is registered; AirCreach never changes it", rec.Name())
	case rec.Origin == svc.OriginManaged && !rec.Installed:
		return fault.User(fault.Conflict, "err.detail.service.is_not_installed", map[string]string{"service": rec.Name()}, "service %s is not installed", rec.Name())
	}
	return nil
}

// capabilities are the runtime's capabilities of a service with what its
// record rules out folded in: every lifecycle operation of a record that
// refuses them all is unavailable, with the refusal as the reason (the
// reads stay as the runtime reports them); each extension the record
// rules out (extRefusal) likewise, and a plan-only extension is no
// operation of the service.
func capabilities(rec svc.Record, c api.Capabilities) api.Capabilities {
	out := api.Capabilities{Ops: c.Ops, Read: c.Read, Ext: make(map[string]api.Support, len(c.Ext)), Panels: c.Panels}
	if why := lifecycleRefusal(rec); why.Key != "" {
		out.Ops = make(map[string]api.Support, len(c.Ops))
		for op := range c.Ops {
			out.Ops[op] = api.Support{Reason: why}
		}
	}
	for name, sup := range c.Ext {
		d, ok := api.Extension(string(rec.Spec.Runtime.Kind), name)
		switch {
		case !ok || d.PlanOnly:
			continue
		case extRefusal(rec, d).Key != "":
			sup = api.Support{Reason: extRefusal(rec, d)}
		}
		out.Ext[name] = sup
	}
	return out
}

func (m *Module) lifecycle(which api.Op) func(module.TypedCall[api.NameParams]) (any, error) {
	return func(c module.TypedCall[api.NameParams]) (any, error) {
		name := c.Params.Name
		rec, _, err := m.load(c.Ctx, name)
		if err != nil {
			return nil, err
		}
		if err := stale(c.Call, rec); err != nil {
			return nil, err
		}
		if err := lifecycleError(rec); err != nil {
			return nil, err
		}
		if err := m.requireHostCapabilityReady(c.Ctx, string(rec.Spec.Runtime.Kind)); err != nil {
			return nil, err
		}
		verb := strings.TrimPrefix(string(which), "service.")
		before, err := m.observe(c.Ctx, name, false)
		if err != nil {
			return nil, err
		}
		if err := capable(name, verb, before); err != nil {
			return nil, err
		}
		ev := event{kind: lifecycleEvent[which], subject: name}
		act := api.Step{Intent: lifecycleIntent[which], Target: name, Expect: rec.Spec.Identity()}
		var st api.PlanStatus
		d, changed := intent(rec.Spec.Desired, which)
		policy, restarts := restartPolicy[which]
		if dk := rec.Spec.Runtime.Docker; restarts && dk != nil && dk.Restart != policy {
			changed = true
		}
		if changed {
			next := rec
			next.Spec.Desired = d
			if dk := rec.Spec.Runtime.Docker; restarts && dk != nil {
				nd := *dk
				nd.Restart = policy
				next.Spec.Runtime.Docker = &nd
			}
			st, err = m.put(c.Call, next, rec.Revision, ev, nil, []api.Step{act})
		} else {
			st, err = m.keep(c.Call, rec, ev, act)
		}
		if err != nil {
			return nil, err
		}
		after, _ := m.observe(c.Ctx, name, false)
		return result(st, api.Result("result.service.lifecycle", "verb", verb, "name", name, "phase", after.Phase)), nil
	}
}

// restartPolicy is the restart policy a container's enable and disable
// set (the engine's, host/docker): the record keeps it as the expected
// policy, so the change is no drift.
var restartPolicy = map[api.Op]string{api.OpServiceEnable: "unless-stopped", api.OpServiceDisable: "no"}

// intent is what an airctl lifecycle command means for the desired state:
// start/restart → running, stop → stopped, enable/disable → enabled or
// not. Only changes made around airctl are drift.
func intent(d svc.Desired, which api.Op) (svc.Desired, bool) {
	next := d
	switch which {
	case api.OpServiceStart, api.OpServiceRestart:
		next.State = svc.RunRunning
	case api.OpServiceStop:
		next.State = svc.RunStopped
	case api.OpServiceEnable:
		next.Enabled = svc.Bool(true)
	case api.OpServiceDisable:
		next.Enabled = svc.Bool(false)
	}
	same := next.State == d.State && (next.Enabled == d.Enabled ||
		(next.Enabled != nil && d.Enabled != nil && *next.Enabled == *d.Enabled))
	return next, !same
}

// uninstall removes airctl's drop-in. A managed unit is stopped and
// disabled first (no restart choice). An adopted unit stays; the
// operator chooses whether one that runs is restarted with its vendor
// settings (D-11): without a choice the request is refused, never
// guessed. The vendor unit is released: the record becomes a managed
// one, not installed.
func (m *Module) uninstall(c module.TypedCall[api.ServiceUninstallParams]) (any, error) {
	p := c.Params
	name := p.Name
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := stale(c.Call, rec); err != nil {
		return nil, err
	}
	if err := m.requireRecordHostCapabilityReady(c.Ctx, rec); err != nil {
		return nil, err
	}
	if managedContainer(rec) {
		return m.uninstallContainer(c.Call, rec, p)
	}
	if !rec.Renders() && rec.Origin == svc.OriginAdopted {
		return nil, fault.User(fault.Conflict, "err.detail.service.is_a_container_aircreach_install_2", map[string]string{"service": fmt.Sprint(name)}, "service %s is a container: AirCreach installed nothing on it; service delete releases it (the container stays)", name)
	}
	adopted := rec.Origin == svc.OriginAdopted
	if !adopted && rec.Origin != svc.OriginManaged {
		return nil, fault.User(fault.Conflict, "err.detail.service.service_aircreach_unit", map[string]string{"service": fmt.Sprint(name), "value": fmt.Sprint(rec.Origin)}, "service %s is %s and has no AirCreach unit", name, rec.Origin)
	}
	if !rec.Installed {
		return nil, fault.User(fault.Conflict, "err.detail.service.is_not_installed", map[string]string{"service": fmt.Sprint(name)}, "service %s is not installed", name)
	}
	switch {
	case adopted && p.Restart == nil:
		return nil, fault.User(fault.Invalid, "err.detail.service.service_adopted_unit_choose_whether_restarted", map[string]string{"service": fmt.Sprint(name)}, "service %s is an adopted unit: choose whether it is restarted with its vendor settings after the uninstall (restart: true or false)", name)
	case !adopted && p.Restart != nil && *p.Restart:
		return nil, fault.User(fault.Invalid, "err.detail.service.service_managed_unit_which_uninstall_stops", map[string]string{"service": fmt.Sprint(name)}, "service %s is a managed unit, which the uninstall stops: restart does not apply", name)
	}
	unitName := rec.UnitName()
	before, err := m.observe(c.Ctx, name, false)
	if err != nil {
		return nil, err
	}
	remove := api.Step{Intent: api.IntentUnitDropinRemove, Target: unitName, Expect: before.ArtifactDigest}
	var steps []api.Step
	if adopted {
		steps = append(steps, remove)
		if *p.Restart && active(before) {
			steps = append(steps, api.Step{Intent: api.IntentServiceRestart, Target: name})
		}
	} else {
		steps = append(steps, api.Step{Intent: api.IntentServiceStop, Target: name}, api.Step{Intent: api.IntentServiceDisable, Target: name}, remove)
	}
	next := rec
	next.Installed = false
	next.ArtifactDigest = ""
	next.Delivered = nil
	if adopted {
		next.Origin = svc.OriginManaged
		next.Spec.Runtime.Systemd.Unit.Name = svc.UnitName(name)
	}
	st, err := m.put(c.Call, next, rec.Revision, event{api.EventServiceUninstalled, name, unitName}, steps, nil)
	if err != nil {
		return nil, err
	}
	text := api.Result("result.service.uninstalled", "name", name)
	if adopted && !*p.Restart && active(before) {
		text = api.Result("result.service.uninstalled_running", "name", name)
	}
	return result(st, text), nil
}

// backup archives the service directory (service.backup: the host agent reads
// it as the registered run identity and publishes the archive under its
// service backups directory).
func (m *Module) backup(c module.TypedCall[api.ServiceBackupParams]) (any, error) {
	p := c.Params
	name := p.Name
	rec, _, err := m.load(c.Ctx, name)
	if err != nil {
		return nil, err
	}
	if err := stale(c.Call, rec); err != nil {
		return nil, err
	}
	if d := rec.Spec.Runtime.Docker; d != nil {
		if err := m.requireRecordHostCapabilityReady(c.Ctx, rec); err != nil {
			return nil, err
		}
		return m.backupContainer(c.Call, rec, p)
	}
	if len(p.Mounts) > 0 {
		return nil, fault.User(fault.Invalid, "err.detail.service.service_systemd_service_archive_service_director", map[string]string{"service": fmt.Sprint(name)}, "service %s is a systemd service: its archive is its service directory (no mounts)", name)
	}
	if !rec.Renders() {
		return nil, fault.User(fault.Conflict, "err.detail.service.service_service_directory", map[string]string{"service": fmt.Sprint(name), "value": fmt.Sprint(rec.Origin), "other": fmt.Sprint(rec.Spec.Runtime.Kind)}, "service %s is %s %s and has no service directory", name, rec.Origin, rec.Spec.Runtime.Kind)
	}
	if p.PolicyID == "" {
		return nil, fault.User(fault.Invalid, "err.detail.service.policy_id_required", nil, "policy_id is required")
	}
	if m.Backups == nil {
		return nil, fault.User(fault.Internal, "err.detail.internal", nil, "backup runner is not configured")
	}
	res, err := m.Backups.RunServiceBackup(c.Ctx, port.ServiceBackupRequest{
		ServiceName: name,
		PolicyID:    p.PolicyID,
	})
	if err != nil {
		return nil, err
	}
	return api.OpResult{
		Text: api.Result("result.service.archive", "path", res.ObjectKey),
		Detail: map[string]string{
			"run_id":      res.RunID,
			"snapshot_id": res.SnapshotID,
			"object_key":  res.ObjectKey,
		},
	}, nil
}
