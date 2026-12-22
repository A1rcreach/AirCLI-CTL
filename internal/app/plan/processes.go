package plan

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/machine"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Processes is the machine module for the handover of a live process to
// a service: process.stop (Target = the service it is handed to, Expect =
// "<pid>:<start>", payload api.ProcessStop) stops the process and its
// descendants. The floor: the process is still the one the plan names
// (its start time), it is adoptable (machine.ProcessBlocked: no system
// unit's or container's process, no interactive program, nothing under a
// process manager — airctl's own processes all run in its units), and it
// runs as the account the service is registered to run as (root only for
// a service registered as root, which needs the run-as exception the
// drop-in floor checks). Before the signal it records the undo: start
// the process again, as it was started, in a transient unit.
type Processes struct {
	Store     port.UnitOfWork[port.RegistryRepo]
	Procs     spi.Processes
	Signal    spi.Signaler
	Transient spi.TransientRunner
	Directory spi.Directory
	// Grace is how long the processes have after SIGTERM before SIGKILL.
	Grace time.Duration
}

// DefaultGrace is the time a stopped process has to exit by itself.
const DefaultGrace = 10 * time.Second

const undoRespawn = "plan.process.respawn"

var processExpect = regexp.MustCompile(`^([1-9][0-9]{0,9}):([0-9]{1,20})$`)

// respawn is the undo of a process.stop: how the process was started.
type respawn struct {
	Name   string   `json:"name"` // the transient unit
	PID    uint32   `json:"pid"`
	Start  uint64   `json:"start"`
	Argv   []string `json:"argv"`
	Dir    string   `json:"dir"`
	UID    uint32   `json:"uid"`
	GID    uint32   `json:"gid"`
	Env    []string `json:"env"`
	Stdout string   `json:"stdout"`
	Stderr string   `json:"stderr"`
}

func (p *Processes) Intents() []api.Intent { return []api.Intent{api.IntentProcessStop} }

// processID parses a process.stop Expect.
func processID(expect string) (spi.ProcessID, bool) {
	m := processExpect.FindStringSubmatch(expect)
	if m == nil {
		return spi.ProcessID{}, false
	}
	pid, err1 := strconv.ParseUint(m[1], 10, 32)
	start, err2 := strconv.ParseUint(m[2], 10, 64)
	return spi.ProcessID{PID: uint32(pid), Start: start}, err1 == nil && err2 == nil
}

// Check is the static floor: a service name, "<pid>:<start>" and a
// payload naming at most 64 environment variables.
func (p *Processes) Check(s api.Step) error {
	if err := validate.ServiceName(s.Target); err != nil {
		return err
	}
	if _, ok := processID(s.Expect); !ok {
		return fault.User(fault.Invalid, "err.detail.plan.process_stop_expect", nil, "process.stop expects <pid>:<start>")
	}
	var pl api.ProcessStop
	if err := decodeStrict(s.Payload, &pl); err != nil {
		return err
	}
	if len(pl.Env) > 64 {
		return fault.User(fault.Invalid, "err.detail.plan.process_stop_env", nil, "process.stop keeps at most 64 environment variables")
	}
	return nil
}

// Run checks the floor, records the respawn and stops the process tree.
func (p *Processes) Run(ctx context.Context, op *journal.Op, s api.Step) ([]machine.Owned, error) {
	id, _ := processID(s.Expect)
	var pl api.ProcessStop
	if err := decodeStrict(s.Payload, &pl); err != nil {
		return nil, err
	}
	reg, err := registered(ctx, p.Store, s.Target, "process.stop")
	if err != nil {
		return nil, err
	}
	if reg.Ref.Kind != runtimes.Systemd || reg.Origin != "managed" {
		return nil, fault.User(fault.SafetyCheck, "err.detail.plan.process_handed_managed_systemd_service", map[string]string{"name": fmt.Sprint(s.Target)}, "a process is handed over only to a managed systemd service; %s is not", s.Target)
	}
	all, err := p.Procs.All()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(all, func(x spi.ProcessInfo) bool { return x.PID == id.PID })
	if i < 0 || all[i].Start != id.Start {
		return nil, fault.User(fault.Conflict, "err.detail.plan.process_process_plan_names_exited_pid", map[string]string{"process": fmt.Sprint(id.PID)}, "process %d is not the process the plan names (it exited or the PID was reused)", id.PID)
	}
	ps := module.MachineProcs(all)
	if why := machine.ProcessBlocked(ps, id.PID); why.Key != "" {
		return nil, fault.User(fault.SafetyCheck, "err.detail.plan.process_cannot_be_adopted", map[string]string{"process": fmt.Sprint(id.PID)}, "process %d cannot be adopted: %s", id.PID, why.Key)
	}
	u, err := p.Directory.User(reg.RunUser)
	if err != nil {
		return nil, err
	}
	if u.UID != all[i].UID {
		return nil, fault.User(fault.SafetyCheck, "err.detail.plan.process_runs_uid_service_uid", map[string]string{"process": fmt.Sprint(id.PID), "uid": fmt.Sprint(all[i].UID), "service": fmt.Sprint(s.Target), "user": fmt.Sprint(reg.RunUser), "service_uid": fmt.Sprint(u.UID)}, "process %d runs as uid %d, service %s as %s (uid %d)", id.PID, all[i].UID, s.Target, reg.RunUser, u.UID)
	}
	snap, err := p.Procs.Snapshot(id.PID)
	if err != nil {
		return nil, err
	}
	env, err := p.Procs.Environ(id.PID, id.Start)
	if err != nil {
		return nil, err
	}
	var extraArgs []string
	if len(snap.Argv) > 1 {
		extraArgs = snap.Argv[1:]
	}
	r := respawn{Name: fmt.Sprintf("airctl-respawn-%s-%d.service", s.Target, id.PID), PID: id.PID, Start: id.Start,
		Argv: append([]string{snap.Exe}, extraArgs...), Dir: snap.Cwd, UID: snap.UID, GID: snap.GID, Env: []string{},
		Stdout: outputFile(snap.Stdout), Stderr: outputFile(snap.Stderr)}
	for _, k := range pl.Env {
		if v, ok := env[k]; ok {
			r.Env = append(r.Env, k+"="+v)
		}
	}
	if err := op.Undo(ctx, journal.NewStep(undoRespawn, r)); err != nil {
		return nil, err
	}
	targets := []spi.ProcessID{id}
	for _, kid := range machine.ProcessTree(ps, id.PID) {
		j := slices.IndexFunc(all, func(x spi.ProcessInfo) bool { return x.PID == kid })
		targets = append(targets, spi.ProcessID{PID: kid, Start: all[j].Start})
	}
	return nil, p.Signal.Stop(ctx, targets, p.Grace)
}

// outputFile is where a respawned process's output goes: the file the
// original wrote to, or the journal for a terminal, pipe or socket.
func outputFile(target string) string {
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "/dev/") || strings.HasSuffix(target, " (deleted)") {
		return ""
	}
	return target
}

// RegisterCompensators registers the undo: a process that is still the
// one stopped (the stop never reached it) is left alone; otherwise it is
// started again in a transient unit, as it was started.
func (p *Processes) RegisterCompensators(j *journal.Journal) {
	journal.Compensate(j, undoRespawn, func(ctx context.Context, r respawn) error {
		if pi, err := p.Procs.Process(r.PID); err == nil && pi.Start == r.Start {
			return nil
		}
		return p.Transient.StartTransient(ctx, r.Name, spi.Transient{Argv: r.Argv, Dir: r.Dir, UID: r.UID, GID: r.GID,
			Env: r.Env, Stdout: r.Stdout, Stderr: r.Stderr})
	})
}
