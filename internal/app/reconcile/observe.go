package reconcile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path"
	"sort"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/domain/reconcile"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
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
	return r.Origin == svc.OriginRegistered || r.State == svc.StateInstalled
}

// snapshot observes the named services (all reconciled ones when names is
// empty) and computes their drift. total is the number of records.
func (m *Module) snapshot(ctx context.Context, names []string) ([]subject, int, error) {
	var recs []svc.Record
	approvals := map[string][]string{}
	err := m.Store.Read(ctx, func(tx port.Tx) error {
		var err error
		if recs, err = tx.ListServices(); err != nil {
			return err
		}
		for _, r := range recs {
			for _, k := range []string{svc.ApprovalRunAs, svc.ApprovalSandbox} {
				if _, err := tx.GetApproval(r.Name, k); err == nil {
					approvals[r.Name] = append(approvals[r.Name], k)
				} else if !errors.Is(err, port.ErrNotFound) {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	byName := map[string]svc.Record{}
	for _, r := range recs {
		byName[r.Name] = r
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
				return nil, 0, err
			}
			r, ok := byName[n]
			if !ok {
				return nil, 0, kit.NotFound("service %s is not registered", n)
			}
			if !reconciled(r) {
				return nil, 0, kit.Conflict("service %s is not installed; there is nothing to reconcile", n)
			}
			if !seen[n] {
				seen[n] = true
				sel = append(sel, r)
			}
		}
	}
	sort.Slice(sel, func(i, j int) bool { return sel[i].Name < sel[j].Name })

	var needPorts, needContainers bool
	for _, r := range sel {
		needPorts = needPorts || len(r.Spec.Desired.Ports) > 0
		needContainers = needContainers || len(r.Spec.Containers) > 0
	}
	listeners := map[int][]dr.Owner{}
	if needPorts {
		ls, err := m.Procs.Listeners()
		if err != nil {
			return nil, 0, err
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
		s, err := m.observe(ctx, r, approvals[r.Name], listeners, containers)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, s)
	}
	return out, len(recs), nil
}

func (m *Module) observe(ctx context.Context, r svc.Record, approvals []string, listeners map[int][]dr.Owner, containers map[string]bool) (subject, error) {
	t := dr.Target{Name: r.Name, Origin: r.Origin, Unit: r.Unit, Revision: r.Revision, UnitDigest: r.UnitDigest,
		Desired: r.Spec.Desired, Containers: r.Spec.Containers, UID: -1, GID: -1,
		Rendered: r.Origin != svc.OriginRegistered && r.State == svc.StateInstalled,
		Plain:    svc.Classify(r, approvals, m.Env.Ops()).Plain}
	if t.Rendered {
		t.ExecStart = append([]string{svc.BinaryPath(m.Env.Layout.Root, r.Spec)}, r.Spec.ExecStart[1:]...)
		t.User, t.Group = r.Spec.User, r.Spec.Group
		if u, err := m.Accounts.User(t.User); err == nil {
			t.UID = int64(u.UID)
		}
		if g, err := m.Accounts.Group(t.Group); err == nil {
			t.GID = int64(g.GID)
		}
	}
	var o dr.Observed
	if r.Unit != "" {
		st, err := m.Units.Status(ctx, r.Unit)
		switch {
		case err == nil:
			o.LoadState, o.ActiveState, o.SubState, o.UnitFileState = st.LoadState, st.ActiveState, st.SubState, st.UnitFileState
			o.ExecStart, o.User, o.Group, o.MainPID = st.ExecStart, st.User, st.Group, st.MainPID
			o.DropIns = unitDropIns(r.Unit, st.DropInPaths)
			if st.MainPID > 0 && m.Procs != nil {
				if pi, err := m.Procs.Process(st.MainPID); err == nil {
					o.Process = &dr.Process{PID: pi.PID, UID: pi.UID, GID: pi.GID, Unit: pi.Unit}
				}
			}
		case errors.Is(err, port.ErrNotFound):
			o.LoadState = "not-found"
		default:
			return subject{}, err
		}
	}
	if t.Rendered {
		text, _, err := m.UnitFiles.Read(r.Unit)
		switch {
		case err == nil:
			o.UnitFile, o.UnitDigest = dr.FilePresent, svc.TextDigest(text)
		case errors.Is(err, port.ErrNotFound):
			o.UnitFile = dr.FileMissing
		default:
			o.UnitFile = dr.FileUnreadable
		}
	}
	if len(r.Spec.Desired.Ports) > 0 {
		o.Listeners = map[int][]dr.Owner{}
		for _, p := range r.Spec.Desired.Ports {
			if ows := listeners[p]; len(ows) > 0 {
				o.Listeners[p] = ows
			}
		}
	}
	if len(r.Spec.Containers) > 0 {
		o.Containers = map[string]bool{}
		for _, c := range r.Spec.Containers {
			o.Containers[c] = containers[c]
		}
	}
	return subject{rec: r, target: t, obs: o, drift: dr.Diff(t, o), fp: dr.Fingerprint(t, o)}, nil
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
		h.Write([]byte(s.rec.Name + "=" + s.fp + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func scope(subs []subject) []string {
	out := make([]string, len(subs))
	for i, s := range subs {
		out[i] = s.rec.Name
	}
	return out
}

// DriftFields returns the drifted field names per reconciled service (for
// service status/list).
func (m *Module) DriftFields(ctx context.Context) (map[string][]string, error) {
	subs, _, err := m.snapshot(ctx, nil)
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, s := range subs {
		for _, d := range s.drift {
			out[s.rec.Name] = append(out[s.rec.Name], d.Field)
		}
	}
	return out, nil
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
