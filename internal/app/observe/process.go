package observe

import (
	"fmt"
	"slices"
	"strconv"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// processCandidates are the process trees an adoption could take over
// (machine.ProcessCandidates), each with its snapshot.
func (m *Module) processCandidates() ([]api.Candidate, error) {
	all, err := m.Procs.All()
	if err != nil {
		return nil, err
	}
	ls, err := m.Procs.Listeners()
	if err != nil {
		return nil, err
	}
	var out []api.Candidate
	for _, c := range machine.ProcessCandidates(module.MachineProcs(all)) {
		s, err := m.snapshot(c.PID, c.Tree, ls)
		if err != nil {
			continue // exited meanwhile
		}
		s.Blocked = reasonText(c.Blocked)
		out = append(out, api.Candidate{Source: "process", Process: &s, Summary: summary(s), Blocked: reasonText(c.Blocked)})
	}
	return out, nil
}

func summary(s api.ProcessSnapshot) api.Text {
	line := s.Exe
	if len(s.Argv) > 1 {
		line += " …"
	}
	return api.Result("result.candidate.summary.process", "exe", line, "user", s.User, "pid", strconv.FormatUint(uint64(s.Process.PID), 10))
}

func reasonText(r machine.Reason) api.Text {
	if r.Key == "" {
		return api.Text{}
	}
	return catalogText(r.Key, r.Args)
}

// snapshot is one process on the wire: how it started, who runs it, its
// tree and the ports the tree listens on.
func (m *Module) snapshot(pid uint32, tree []uint32, ls []spi.Listener) (api.ProcessSnapshot, error) {
	s, err := m.Procs.Snapshot(pid)
	if err != nil {
		return api.ProcessSnapshot{}, err
	}
	out := api.ProcessSnapshot{Process: api.ProcessRef{PID: pid, Start: s.Start}, UID: s.UID, GID: s.GID, Exe: s.Exe,
		Argv: s.Argv, Cwd: s.Cwd, AgeSec: int64(s.Age.Seconds()), Tree: tree, Ports: []int{}, Stdout: s.Stdout,
		Stderr: s.Stderr, EnvNames: s.EnvNames, Cgroup: s.Cgroup}
	if out.Tree == nil {
		out.Tree = []uint32{}
	}
	if out.Argv == nil {
		out.Argv = []string{}
	}
	if out.EnvNames == nil {
		out.EnvNames = []string{}
	}
	if u, err := m.Directory.UserByUID(s.UID); err == nil {
		out.User = u.Name
	}
	if gs, err := m.Directory.Groups(); err == nil {
		if i := slices.IndexFunc(gs, func(g spi.Group) bool { return g.GID == s.GID }); i >= 0 {
			out.Group = gs[i].Name
		}
	}
	for _, l := range ls {
		if (l.PID == pid || slices.Contains(tree, l.PID)) && !slices.Contains(out.Ports, l.Port) {
			out.Ports = append(out.Ports, l.Port)
		}
	}
	slices.Sort(out.Ports)
	return out, nil
}

// process reads one process an adoption would take over (state.process):
// its snapshot, why it cannot be adopted and the values of the
// environment variables asked for (only those it has).
func (m *Module) process(c *module.Call) (any, error) {
	p := c.Params.(*api.StateProcessParams)
	if p.Process.PID == 0 || len(p.Env) > 64 {
		return nil, fault.User(fault.Invalid, "err.detail.service.process_pid_most_64_variables", nil, "a process PID and at most 64 variables")
	}
	all, err := m.Procs.All()
	if err != nil {
		return nil, err
	}
	ps := module.MachineProcs(all)
	i := slices.IndexFunc(all, func(x spi.ProcessInfo) bool { return x.PID == p.Process.PID })
	if i < 0 {
		return nil, fault.User(fault.NotFound, "err.detail.service.process_does_not_exist", map[string]string{"process": fmt.Sprint(p.Process.PID)}, "process %d does not exist", p.Process.PID)
	}
	if p.Process.Start != 0 && all[i].Start != p.Process.Start {
		return nil, fault.User(fault.Conflict, "err.detail.service.process_another_process_now_restarted_pid", map[string]string{"process": fmt.Sprint(p.Process.PID)}, "process %d is another process now (it was restarted or the PID reused)", p.Process.PID)
	}
	ls, err := m.Procs.Listeners()
	if err != nil {
		return nil, err
	}
	s, err := m.snapshot(p.Process.PID, machine.ProcessTree(ps, p.Process.PID), ls)
	if err != nil {
		return nil, err
	}
	s.Blocked = reasonText(machine.ProcessBlocked(ps, p.Process.PID))
	if len(p.Env) > 0 {
		env, err := m.Procs.Environ(p.Process.PID, s.Process.Start)
		if err != nil {
			return nil, err
		}
		s.Env = map[string]string{}
		for _, k := range p.Env {
			if v, ok := env[k]; ok {
				s.Env[k] = v
			}
		}
	}
	return s, nil
}
