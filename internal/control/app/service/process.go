package service

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// adoptProcess hands a live process over to a managed systemd service:
// a new one whose contract is how the process was started (its program
// and arguments, its directory inside the service directory, its account
// and the environment variables the admin keeps), or a created, not yet
// installed one whose contract already runs exactly that (the way for a
// contract that needs an grant first). One plan registers the
// service, writes its unit, enables it, stops the process tree
// (process.stop, which expects the process's start time) and starts the
// unit; when anything fails the host agent rolls back and starts the process
// again as it was. The service is down between the stop and the start.
func (m *Module) adoptProcess(c *module.Call, p *api.ServiceAdoptParams) (any, error) {
	if p.Process == nil || p.Process.PID == 0 || p.Ref.Kind != "" {
		return nil, fault.New(fault.Invalid, "a process adoption names a process (pid) and no runtime object")
	}
	if reserved(p.Name) {
		return nil, fault.New(fault.Invalid, "service names starting with airctl are reserved")
	}
	ops, h, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	snap, err := m.Machine.Process(c.Ctx, api.StateProcessParams{Process: *p.Process, Env: p.Env})
	if err != nil {
		return nil, err
	}
	pid := snap.Process.PID
	if snap.Blocked != "" {
		return nil, fault.New(fault.SafetyCheck, "process %d cannot be adopted: %s", pid, snap.Blocked)
	}
	if snap.User == "" || snap.Group == "" {
		return nil, fault.New(fault.SafetyCheck, "process %d runs as uid %d gid %d, which have no account", pid, snap.UID, snap.GID)
	}
	home := p.Home
	if home == "" {
		home = svc.DefaultHome
	}
	on, err := monitorDefault(h, home, p.Group)
	if err != nil {
		return nil, err
	}
	if p.Group != "" {
		if err := validate.ServiceGroup(p.Group); err != nil {
			return nil, err
		}
	}
	dir := svc.TargetDir(h.Root, svc.Spec{Home: home, Group: p.Group, Name: p.Name})
	wd, ok := within(snap.Cwd, dir)
	if !ok {
		return nil, fault.New(fault.Invalid, "process %d runs in %s, outside the service directory %s: a service runs in its directory", pid, snap.Cwd, dir)
	}
	exec := svc.Exec{Argv: append([]string{snap.Exe}, snap.Argv[1:]...), WorkingDir: wd, Env: map[string]string{}}
	for _, k := range p.Env {
		v, ok := snap.Env[k]
		if !ok {
			return nil, fault.New(fault.Invalid, "process %d has no environment variable %s", pid, k)
		}
		exec.Env[k] = v // a secret-looking name is refused by the contract's validation
	}
	run := svc.RunIdentity{User: snap.User, Group: snap.Group}
	var next svc.Record
	var apps svc.Grants
	if c.Grant.Resource.Service != nil {
		rec, a, err := m.load(c.Ctx, p.Name)
		if err != nil {
			return nil, err
		}
		if err := stale(c, rec); err != nil {
			return nil, err
		}
		sd := rec.Spec.Runtime.Systemd
		switch {
		case rec.Origin != svc.OriginManaged || sd == nil || rec.Installed:
			return nil, fault.New(fault.Conflict, "a process is handed over to a new service or to a created, not yet installed managed one; %s is neither", p.Name)
		case rec.Spec.Home != home || rec.Spec.Group != p.Group:
			return nil, fault.New(fault.Conflict, "service %s lives in %s, not %s", p.Name, svc.TargetDir(h.Root, rec.Spec), dir)
		case len(p.Env) > 0:
			return nil, fault.New(fault.Invalid, "service %s exists: its contract sets the environment, adopt without env", p.Name)
		case !slices.Equal(sd.Exec.Argv, exec.Argv) || clean(sd.Exec.WorkingDir) != clean(wd) || sd.Run != run:
			return nil, fault.New(fault.Conflict, "service %s runs %q in %q as %s:%s; process %d is %q in %q as %s:%s", p.Name,
				sd.Exec.Argv, clean(sd.Exec.WorkingDir), sd.Run.User, sd.Run.Group, pid, exec.Argv, clean(wd), run.User, run.Group)
		}
		if err := safe(rec); err != nil {
			return nil, err
		}
		next, apps = rec, a
	} else {
		next = svc.Record{Origin: svc.OriginManaged, Monitor: monitorFromAPI(api.ServiceMonitorConfig{}, on), Spec: svc.Spec{Name: p.Name, Home: home, Group: p.Group,
			Runtime:     svc.RuntimeSpec{Kind: svc.RuntimeSystemd, Systemd: &svc.SystemdSpec{Run: run, Exec: exec}},
			ListenPorts: snap.Ports}}
		next.Spec.Normalize(svc.OriginManaged, ops)
		if err := checkSpec(next.Spec, svc.OriginManaged, nil, ops); err != nil {
			return nil, err
		}
	}
	if err := m.unitFree(c.Ctx, next.UnitName()); err != nil {
		return nil, err
	}
	var notes []string
	if err := granted(next, apps, ops); err != nil {
		if !p.DryRun {
			if c.Grant.Resource.Service == nil {
				return nil, fault.New(fault.Denied, "%v: create %s with this contract first (service create --from-file), grant it, then adopt the process into it", err, p.Name)
			}
			return nil, err
		}
		notes = append(notes, fmt.Sprintf("%v: create the service with this contract, grant it, then adopt the process into it", err))
	}
	art, delivered, err := m.render(c.Ctx, next.Spec)
	if err != nil {
		return nil, err
	}
	expect := fmt.Sprintf("%d:%d", pid, snap.Process.Start)
	dropin, err := step(api.IntentUnitDropinApply, art.Unit, "", api.UnitDropin{Content: art.Text})
	if err != nil {
		return nil, err
	}
	stop, err := step(api.IntentProcessStop, p.Name, expect, api.ProcessStop{Env: slices.Sorted(maps.Keys(next.Spec.Runtime.Systemd.Exec.Env))})
	if err != nil {
		return nil, err
	}
	next.Installed, next.ArtifactDigest, next.Delivered = true, art.Digest, delivered
	next.Spec.Desired.State, next.Spec.Desired.Enabled = svc.RunRunning, svc.Bool(true)
	what := "process " + strconv.FormatUint(uint64(pid), 10)
	preview := sha256hex.Sum([]byte(svc.Digest(next.Spec) + ":" + expect + ":" + strconv.FormatInt(next.Revision, 10)))
	res, err := m.previewed(c, p, next, preview, what, event{api.EventServiceAdopted, p.Name, what},
		dropin, api.Step{Intent: api.IntentServiceEnable, Target: p.Name}, stop, api.Step{Intent: api.IntentServiceStart, Target: p.Name})
	snap.Env = nil
	shown, rerr := m.redacted(c, next.Spec)
	if rerr != nil {
		return nil, rerr
	}
	res.Spec = SpecToAPI(shown.Spec)
	res.Process, res.Unit = &snap, shown.Unit
	res.Notes = append(notes, handover(snap, art.Unit)...)
	if err != nil || p.DryRun {
		return res, err
	}
	res.Message = what + " handed over to " + p.Name + " (" + art.Unit + "); it is a managed service now"
	return res, nil
}

// shownAdoption is an adoption's contract and unit as its answer shows
// them.
type shownAdoption struct {
	Spec svc.Spec
	Unit string
}

// redacted is the contract and unit an adoption answer shows: every
// environment value replaced by api.RedactedValue (the values are the
// process's; they stay in the host agent's and the control service's records).
func (m *Module) redacted(c *module.Call, s svc.Spec) (shownAdoption, error) {
	sd := *s.Runtime.Systemd
	sd.Exec.Env = make(map[string]string, len(s.Runtime.Systemd.Exec.Env))
	for k := range s.Runtime.Systemd.Exec.Env {
		sd.Exec.Env[k] = api.RedactedValue
	}
	s.Runtime.Systemd = &sd
	art, _, err := m.render(c.Ctx, s)
	if err != nil {
		return shownAdoption{}, err
	}
	return shownAdoption{Spec: s, Unit: art.Text}, nil
}

// handover says what the handover does besides the contract.
func handover(s api.ProcessSnapshot, unit string) []string {
	n := []string{fmt.Sprintf("the service is down from the stop of process %d and its %d descendants (SIGTERM, SIGKILL after 10s) until %s runs", s.Process.PID, len(s.Tree), unit)}
	files := map[string]bool{}
	for _, f := range []string{s.Stdout, s.Stderr} {
		if strings.HasPrefix(f, "/") && !strings.HasPrefix(f, "/dev/") && !files[f] {
			files[f] = true
			n = append(n, fmt.Sprintf("it wrote its output to %s; %s writes it to the journal (service logs)", f, unit))
		}
	}
	return append(n, "if the handover fails, the host agent starts the process again as it was, in a transient unit")
}

// within is dir-relative p when p is dir or below it.
func within(p, dir string) (string, bool) {
	if p == dir {
		return "", true
	}
	rel, ok := strings.CutPrefix(path.Clean(p), dir+"/")
	return rel, ok
}

// clean is a working directory with "" and "." the same.
func clean(wd string) string {
	if wd == "" {
		return "."
	}
	return path.Clean(wd)
}
