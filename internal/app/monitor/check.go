package monitor

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	dm "github.com/A1rcreach/AirCLI-CTL/internal/domain/monitor"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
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
			return nil, fault.User(fault.Invalid, "err.detail.service.window_must_be_0_seconds", map[string]string{"name": fmt.Sprint(int(MaxWindow / time.Second))}, "window must be 0..%d seconds", int(MaxWindow/time.Second))
		}
	}
	rec, err := m.Services.Get(c.Ctx, p.Name)
	if errors.Is(err, fault.NotFound) {
		return nil, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "service", "name": fmt.Sprint(p.Name)}, "service %s not found", p.Name)
	}
	if err != nil {
		return nil, err
	}
	in := dm.CheckInput{Service: p.Name, Ports: rec.Monitor.Ports, Window: window.String(), Listening: map[int]bool{}, WantUID: -1}
	unit := rec.Ref.Unit()
	if before, err := m.collect(c.Ctx, rec.Ref); err == nil && before.Observation.Present {
		wait := m.Sleep
		if wait == nil {
			wait = sleep
		}
		if err := wait(c.Ctx, window); err != nil {
			return nil, err
		}
		after, err := m.collect(c.Ctx, rec.Ref)
		if err != nil {
			return nil, err
		}
		b, a := before.Vitals, after.Vitals
		pb, _ := module.Phase(before.Observation)
		pa, _ := module.Phase(after.Observation)
		in.Present = true
		in.Active = pa == machine.PhaseRunning && pb == machine.PhaseRunning
		in.State = a.State
		in.RestartsBefore, in.RestartsAfter = b.Restarts, a.Restarts
		if b.PID != 0 && a.PID != 0 && b.PID != a.PID && a.Restarts == b.Restarts {
			in.RestartsAfter++ // replaced main process without a counted restart
		}
		if pi, err := m.Procs.Process(a.PID); err == nil && a.PID != 0 {
			in.WantUID = int64(pi.UID)
		}
	}
	roots, err := m.Roots.Catalog(c.Ctx)
	if err != nil {
		return nil, err
	}
	dir := rec.Dir(roots)
	pids := m.servicePIDs(unit, dir)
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
	in.Paths = m.pathStates(rec.Monitor.Paths)
	item := dm.Item{Path: dir, Root: rec.Home, Group: rec.Group, Name: rec.Name, Services: []string{rec.Name}}
	var obs []dm.ObservedPath
	for pid := range pids {
		if ps, err := m.Procs.Paths(pid); err == nil {
			obs = append(obs, procPaths(ps)...)
		}
	}
	for _, d := range dm.ExternalDeps(item, obs, &rec, m.Env.Layout.Root) {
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
func (m *Module) servicePIDs(unit, dir string) map[uint32]bool {
	out := map[uint32]bool{}
	ps, err := m.Procs.All()
	if err != nil {
		return out
	}
	for _, p := range ps {
		if (unit != "" && p.Unit == unit) || (unit == "" && dir != "" && p.Exe != "" && validate.Within(dir, p.Exe)) {
			out[p.PID] = true
		}
	}
	return out
}
