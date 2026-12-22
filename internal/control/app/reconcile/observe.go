package reconcile

import (
	"fmt"
	"context"
	"path"
	"sort"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/reconcile"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// subject is one reconciled service: desired, observed, drift.
type subject struct {
	rec    dr.Record
	facts  svc.Facts
	target dr.Target
	drift  []dr.Drift
	fp     string
	phase  string // the observed runtime phase
}

// reconciled: installed managed/adopted services, adopted containers and
// workloads, and registrations. Prepared records (a managed service or container not
// installed) have no runtime state to converge yet.
func reconciled(r dr.Record) bool {
	return r.Origin == dr.OriginRegistered || r.Installed || r.Object != "" && r.Origin != dr.OriginManaged
}

// snapshot observes the named services (every reconciled one when names
// is empty) through state.service and computes their drift.
func (m *Module) snapshot(ctx context.Context, names []string) ([]subject, error) {
	all, err := m.Services.Services(ctx)
	if err != nil {
		return nil, err
	}
	byName := map[string]Service{}
	for _, s := range all {
		byName[s.Record.Name] = s
	}
	var sel []Service
	if len(names) == 0 {
		for _, s := range all {
			if reconciled(s.Record) {
				sel = append(sel, s)
			}
		}
	} else {
		seen := map[string]bool{}
		for _, n := range names {
			if err := validate.ServiceName(n); err != nil {
				return nil, err
			}
			s, ok := byName[n]
			if !ok {
				return nil, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "service", "name": fmt.Sprint(n)}, "service %s is not registered", n)
			}
			if !reconciled(s.Record) {
				return nil, fault.User(fault.Conflict, "err.detail.service.service_installed_there_nothing_reconcile", map[string]string{"service": fmt.Sprint(n)}, "service %s is not installed; there is nothing to reconcile", n)
			}
			if !seen[n] {
				seen[n] = true
				sel = append(sel, s)
			}
		}
	}
	sort.Slice(sel, func(i, j int) bool { return sel[i].Record.Name < sel[j].Record.Name })
	if len(sel) == 0 {
		return nil, nil
	}
	want := make([]string, len(sel))
	for i, s := range sel {
		want[i] = s.Record.Name
	}
	st, err := m.Machine.StateService(ctx, want)
	if err != nil {
		return nil, err
	}
	obs := map[string]api.ServiceObservation{}
	for _, o := range st.Services {
		obs[o.Name] = o
	}
	listeners := map[int][]dr.Owner{}
	for _, l := range st.Listeners {
		listeners[l.Port] = append(listeners[l.Port], dr.Owner{PID: l.PID, UID: l.UID, Unit: l.Unit})
	}
	out := make([]subject, 0, len(sel))
	for _, s := range sel {
		r := s.Record
		t := dr.TargetFrom(r)
		o := observed(r, t, obs[r.Name])
		if len(r.Ports) > 0 {
			o.Listeners = map[int][]dr.Owner{}
			for _, p := range r.Ports {
				if ows := listeners[p]; len(ows) > 0 {
					o.Listeners[p] = ows
				}
			}
		}
		out = append(out, subject{rec: r, facts: s.Facts, target: t, drift: dr.Diff(t, o), fp: dr.Fingerprint(t, o), phase: o.Phase})
	}
	return out, nil
}

// observed converts the host agent's machine facts into the domain's. A
// failed observation (no native view) leaves only the monitor scope
// observed.
func observed(r dr.Record, t dr.Target, ob api.ServiceObservation) dr.Observed {
	o := dr.Observed{Phase: ob.Phase, Reason: ob.Reason.Key, Replaced: ob.Replaced}
	if ob.Name == "" {
		o.Phase, o.Reason = "unknown", "err.detail.service.host_agent_unregistered"
	}
	if d := ob.Native.Docker; d != nil {
		o.Restart = d.Restart
	}
	if k := ob.Native.Kube; k != nil {
		o.Replicas = k.Replicas
	}
	n := ob.Native.Systemd
	if n == nil {
		return o
	}
	o.ActiveState, o.SubState, o.UnitFileState = n.ActiveState, n.SubState, n.UnitFileState
	o.ExecStart, o.User, o.Group, o.MainPID = n.ExecStart, n.User, n.Group, n.MainPID
	o.LoadState = n.LoadState
	if !ob.Present {
		o.LoadState = "not-found"
	}
	o.DropIns = unitDropIns(r.Unit, n.DropIns)
	if t.Rendered {
		if ob.ArtifactDigest != "" {
			o.UnitFile, o.UnitDigest = dr.FilePresent, ob.ArtifactDigest
		} else {
			o.UnitFile = dr.FileMissing
		}
	}
	if p := ob.Process; p != nil {
		o.Process = &dr.Process{PID: p.PID, UID: p.UID, GID: p.GID, Unit: p.Unit}
	}
	return o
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
	var b strings.Builder
	for _, s := range subs {
		b.WriteString(s.rec.Name + "=" + s.fp + "\n")
	}
	return sha256hex.Sum([]byte(b.String()))
}

func scope(subs []subject) []string {
	out := make([]string, len(subs))
	for i, s := range subs {
		out[i] = s.rec.Name
	}
	return out
}
