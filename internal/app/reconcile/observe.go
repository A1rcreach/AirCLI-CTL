package reconcile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/domain/reconcile"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// subject is one reconciled service: desired, observed, drift.
type subject struct {
	rec    svc.Record
	target dr.Target
	obs    dr.Observed
	drift  []dr.Drift
	fp     string
}

// reconciled: installed managed/adopted services and registrations.
// Prepared records have no runtime state to converge yet.
func reconciled(r svc.Record) bool {
	return r.Origin == svc.OriginRegistered || r.Installed
}

// Observer compares service records with the live state (backends,
// /proc, containers). It holds no service dependency: callers pass the
// records.
type Observer struct {
	Env        module.Env
	Backends   port.Backends
	Directory  port.Directory
	Procs      port.Processes
	Containers port.Containers
}

// snapshot observes the named services (all reconciled ones when names is
// empty) and computes their drift. total is the number of records.
func (m *Module) snapshot(ctx context.Context, names []string) ([]subject, int, error) {
	recs, approvals, err := m.Services.Records(ctx)
	if err != nil {
		return nil, 0, err
	}
	subs, err := m.Observer.observeAll(ctx, recs, approvals, names)
	return subs, len(recs), err
}

// DriftFields returns the drifted field names per reconciled service among
// recs (for service status/list).
func (o *Observer) DriftFields(ctx context.Context, recs []svc.Record, approvals map[string][]string) (map[string][]string, error) {
	subs, err := o.observeAll(ctx, recs, approvals, nil)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, s := range subs {
		for _, d := range s.drift {
			out[s.rec.Name()] = append(out[s.rec.Name()], d.Field)
		}
	}
	return out, nil
}

func (m *Observer) observeAll(ctx context.Context, recs []svc.Record, approvals map[string][]string, names []string) ([]subject, error) {
	byName := map[string]svc.Record{}
	for _, r := range recs {
		byName[r.Name()] = r
	}
	var sel []svc.Record
	if len(names) == 0 {
		for _, r := range recs {
			if reconciled(r) {
				sel = append(sel, r)
			}
		}
	} else {
		seen := map[string]bool{}
		for _, n := range names {
			if err := validate.ServiceName(n); err != nil {
				return nil, err
			}
			r, ok := byName[n]
			if !ok {
				return nil, fault.New(fault.NotFound, "service %s is not registered", n)
			}
			if !reconciled(r) {
				return nil, fault.New(fault.Conflict, "service %s is not installed; there is nothing to reconcile", n)
			}
			if !seen[n] {
				seen[n] = true
				sel = append(sel, r)
			}
		}
	}
	sort.Slice(sel, func(i, j int) bool { return sel[i].Name() < sel[j].Name() })

	var needPorts, needContainers bool
	for _, r := range sel {
		needPorts = needPorts || len(r.Spec.Monitor.Ports) > 0
		needContainers = needContainers || len(r.Spec.Monitor.Containers) > 0
	}
	listeners := map[int][]dr.Owner{}
	if needPorts {
		ls, err := m.Procs.Listeners()
		if err != nil {
			return nil, err
		}
		for _, l := range ls {
			listeners[l.Port] = append(listeners[l.Port], dr.Owner{PID: l.PID, UID: l.UID, Unit: l.Unit})
		}
	}
	containers := map[string]bool{}
	if needContainers && m.Containers != nil {
		if cs, err := m.Containers.Running(ctx); err == nil {
			containers = cs
		}
	}
	out := make([]subject, 0, len(sel))
	for _, r := range sel {
		s, err := m.observe(ctx, r, approvals[r.Name()], listeners, containers)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// resolve returns the numeric ids of a run identity (-1 = missing).
func (m *Observer) resolve(run svc.RunIdentity) dr.Resolved {
	ids := dr.Resolved{UID: -1, GID: -1}
	if run.User == "" {
		return ids
	}
	if u, err := m.Directory.User(run.User); err == nil {
		ids.UID = int64(u.UID)
	}
	if g, err := m.Directory.Group(run.Group); err == nil {
		ids.GID = int64(g.GID)
	}
	return ids
}

func (m *Observer) observe(ctx context.Context, r svc.Record, approvals []string, listeners map[int][]dr.Owner, containers map[string]bool) (subject, error) {
	spec := r.Spec
	t := dr.TargetFrom(r, svc.Classify(r, approvals, m.Env.Ops()), m.resolve(spec.Run), m.Env.Layout.Root, m.Env.CredExec)
	o, err := m.observed(ctx, spec, t)
	if err != nil {
		return subject{}, err
	}
	if len(spec.Monitor.Ports) > 0 {
		o.Listeners = map[int][]dr.Owner{}
		for _, p := range spec.Monitor.Ports {
			if ows := listeners[p]; len(ows) > 0 {
				o.Listeners[p] = ows
			}
		}
	}
	if len(spec.Monitor.Containers) > 0 {
		o.Containers = map[string]bool{}
		for _, c := range spec.Monitor.Containers {
			o.Containers[c] = containers[c]
		}
	}
	return subject{rec: r, target: t, obs: o, drift: dr.Diff(t, o), fp: dr.Fingerprint(t, o)}, nil
}

// observed converts the backend's observation into the domain's (the
// domain does not know ports). Services without a unit or process to
// watch have only their monitor scope observed.
func (m *Observer) observed(ctx context.Context, spec svc.Spec, t dr.Target) (dr.Observed, error) {
	var o dr.Observed
	if spec.Unit.Name == "" && !t.Process {
		return o, nil
	}
	b, err := m.Backends.For(spec.Backend)
	if err != nil {
		return o, err
	}
	ob, err := b.Observe(ctx, spec)
	if err != nil {
		return o, err
	}
	o.ActiveState, o.SubState, o.UnitFileState = ob.ActiveState, ob.SubState, ob.UnitFileState
	o.ExecStart, o.User, o.Group, o.MainPID = ob.ExecStart, ob.User, ob.Group, ob.MainPID
	if spec.Unit.Name != "" {
		o.LoadState = ob.LoadState
		if !ob.Present {
			o.LoadState = "not-found"
		}
		o.DropIns = unitDropIns(spec.Unit.Name, ob.DropIns)
		if t.Rendered {
			if ob.ArtifactDigest != "" {
				o.UnitFile, o.UnitDigest = dr.FilePresent, ob.ArtifactDigest
			} else {
				o.UnitFile = dr.FileMissing
			}
		}
	}
	if ob.MainPID > 0 && m.Procs != nil {
		if pi, err := m.Procs.Process(ob.MainPID); err == nil {
			o.Process = &dr.Process{PID: pi.PID, UID: pi.UID, GID: pi.GID, Unit: pi.Unit}
		}
	}
	return o, nil
}

// unitDropIns keeps drop-ins specific to the unit (<dir>/<unit>.d/*.conf);
// vendor-wide drop-ins such as service.d/ apply to every unit and are not
// drift of this one.
func unitDropIns(unit string, paths []string) []string {
	var out []string
	for _, p := range paths {
		if path.Base(path.Dir(p)) == unit+".d" {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// digest binds a plan to the fingerprints of its services.
func digest(subs []subject) string {
	h := sha256.New()
	for _, s := range subs {
		h.Write([]byte(s.rec.Name() + "=" + s.fp + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func scope(subs []subject) []string {
	out := make([]string, len(subs))
	for i, s := range subs {
		out[i] = s.rec.Name()
	}
	return out
}

// DriftCount returns (services with drift, services) for health.
func (m *Module) DriftCount(ctx context.Context) (int, int, error) {
	subs, total, err := m.snapshot(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	n := 0
	for _, s := range subs {
		if len(s.drift) > 0 {
			n++
		}
	}
	return n, total, nil
}
