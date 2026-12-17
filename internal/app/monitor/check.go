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
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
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

// vitals are what a health check compares across its window: the
// runtime's own state words, the restart count and the main process.
type vitals struct {
	state         string
	restarts, pid uint32
}

func vitalsOf(o spi.Observation) vitals {
	switch {
	case o.Native.Systemd != nil:
		n := o.Native.Systemd
		return vitals{n.ActiveState + "/" + n.SubState, n.NRestarts, n.MainPID}
	case o.Native.Docker != nil:
		n := o.Native.Docker
		st := n.Status
		if n.Health != "" {
			st += "/" + n.Health
		}
		return vitals{st, uint32(max(n.RestartCount, 0)), 0}
	case o.Native.Compose != nil:
		running, restarts := 0, 0
		for _, m := range o.Native.Compose.Members {
			if m.Status == "running" {
				running++
			}
			restarts += max(m.RestartCount, 0)
		}
		return vitals{fmt.Sprintf("%d/%d running", running, len(o.Native.Compose.Members)), uint32(restarts), 0}
	case o.Native.Kube != nil:
		n := o.Native.Kube
		restarts := 0
		for _, p := range n.Pods {
			restarts += p.Restarts
		}
		return vitals{fmt.Sprintf("%d/%d ready", n.Ready, n.Replicas), uint32(restarts), 0}
	}
	return vitals{}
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
	rec, err := m.Services.Get(c.Ctx, p.Name)
	if errors.Is(err, fault.NotFound) {
		return nil, fault.New(fault.NotFound, "service %s not found", p.Name)
	}
	if err != nil {
		return nil, err
	}
	in := dm.CheckInput{Service: p.Name, Ports: rec.Monitor.Ports, Window: window.String(), Listening: map[int]bool{}, WantUID: -1}
	unit := rec.Ref.Unit()
	if before, err := m.observeRef(c.Ctx, rec.Ref); err == nil && before.Present {
		wait := m.Sleep
		if wait == nil {
			wait = sleep
		}
		if err := wait(c.Ctx, window); err != nil {
			return nil, err
		}
		after, err := m.observeRef(c.Ctx, rec.Ref)
		if err != nil {
			return nil, err
		}
		b, a := vitalsOf(before), vitalsOf(after)
		pb, _ := module.Phase(before)
		pa, _ := module.Phase(after)
		in.Present = true
		in.Active = pa == machine.PhaseRunning && pb == machine.PhaseRunning
		in.State = a.state
		in.RestartsBefore, in.RestartsAfter = b.restarts, a.restarts
		if b.pid != 0 && a.pid != 0 && b.pid != a.pid && a.restarts == b.restarts {
			in.RestartsAfter++ // replaced main process without a counted restart
		}
		if pi, err := m.Procs.Process(a.pid); err == nil && a.pid != 0 {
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
