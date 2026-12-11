package monitor

import (
	"context"
	"errors"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/reconcile"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// check implements monitor.check: a post-deploy health check over a
// stability window (default 10s).
func (m *Module) check(c *module.Call) (any, error) {
	p := c.Params.(*api.MonitorCheckParams)
	if err := validate.ServiceName(p.Name); err != nil {
		return nil, err
	}
	window := DefaultWindow
	if p.WindowSeconds != 0 {
		window = time.Duration(p.WindowSeconds) * time.Second
		if p.WindowSeconds < 0 || window > MaxWindow {
			return nil, fault.New(fault.Invalid, "window must be 0..%d seconds", int(MaxWindow/time.Second))
		}
	}
	var rec service.Record
	var drift []reconcile.Drift
	err := m.Store.Read(c.Ctx, func(tx port.Tx) error {
		var err error
		if rec, err = tx.GetService(p.Name); err != nil {
			return err
		}
		st, err := tx.GetDrift(p.Name)
		if err == nil {
			drift = st.Drift
		} else if !errors.Is(err, fault.NotFound) {
			return err
		}
		return nil
	})
	if errors.Is(err, fault.NotFound) {
		return nil, fault.New(fault.NotFound, "service %s not found", p.Name)
	}
	if err != nil {
		return nil, err
	}
	in := dm.CheckInput{Service: p.Name, Ports: rec.Spec.Monitor.Ports, Window: window.String(), Listening: map[int]bool{}}
	for _, d := range drift {
		in.Drift = append(in.Drift, d.Field+": "+d.Actual)
	}
	unit := rec.UnitName()
	if unit != "" && m.Units != nil {
		before, err := m.Units.Status(c.Ctx, unit)
		if err == nil && before.LoadState == "loaded" {
			wait := m.Sleep
			if wait == nil {
				wait = sleep
			}
			if err := wait(c.Ctx, window); err != nil {
				return nil, err
			}
			after, err := m.Units.Status(c.Ctx, unit)
			if err != nil {
				return nil, err
			}
			in.Present = true
			in.Active = after.ActiveState == "active" && before.ActiveState == "active"
			in.State = after.ActiveState + "/" + after.SubState
			in.RestartsBefore, in.RestartsAfter = before.NRestarts, after.NRestarts
			if before.MainPID != 0 && after.MainPID != 0 && before.MainPID != after.MainPID && after.NRestarts == before.NRestarts {
				in.RestartsAfter++ // replaced main process without a counted restart
			}
			if pi, err := m.Procs.Process(after.MainPID); err == nil && after.MainPID != 0 {
				in.WantUID = pi.UID
			}
		}
	}
	pids := m.servicePIDs(rec, unit)
	if !in.Present && len(pids) > 0 {
		in.Present, in.Active, in.State = true, true, "process running"
	}
	if ls, err := m.Procs.Listeners(); err == nil {
		for _, l := range ls {
			if (unit != "" && l.Unit == unit) || pids[l.PID] {
				in.Listening[l.Port] = true
			}
		}
	}
	in.Paths = m.pathStates(rec.Spec.Monitor.Paths)
	item := dm.Item{Path: service.TargetDir(m.Env.Layout.Root, rec.Spec), Kind: rec.Kind(), Name: rec.Name(), Service: rec.Name()}
	var obs []dm.ObservedPath
	for pid := range pids {
		if ps, err := m.Procs.Paths(pid); err == nil {
			obs = append(obs, ps...)
		}
	}
	for _, d := range dm.ExternalDeps(item, obs, &rec.Spec) {
		if !d.Declared {
			in.Undeclared = append(in.Undeclared, d)
		}
	}
	r := dm.Judge(in)
	res := api.MonitorCheckResult{Service: r.Service, Status: r.Status, Checks: []api.MonitorCheckItem{}}
	for _, ci := range r.Checks {
		res.Checks = append(res.Checks, api.MonitorCheckItem{Name: ci.Name, Status: ci.Status, Detail: ci.Detail})
	}
	return res, nil
}

// servicePIDs are the live processes of a service: in its unit, or (no
// unit) running from its directory.
func (m *Module) servicePIDs(rec service.Record, unit string) map[uint32]bool {
	out := map[uint32]bool{}
	ps, err := m.Procs.All()
	if err != nil {
		return out
	}
	dir := service.TargetDir(m.Env.Layout.Root, rec.Spec)
	for _, p := range ps {
		if (unit != "" && p.Unit == unit) || (unit == "" && p.Exe != "" && dm.Under(p.Exe, dir)) {
			out[p.PID] = true
		}
	}
	return out
}
