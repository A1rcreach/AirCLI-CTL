package e2e_test

import (
	"encoding/json"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// nohup puts a process tree (pid and one child listening on port) into
// the fake /proc: started as argv in cwd by uid:gid, its output in
// cwd/nohup.out, an old enough orphan outside every unit.
func nohup(w *world.World, pid uint32, cwd string, uid, gid uint32, port int) {
	w.Procs.Extra = append(w.Procs.Extra,
		spi.ProcessInfo{PID: pid, PPID: 1, Start: 700 + uint64(pid), Age: 5 * time.Minute, Comm: "sleep", UID: uid, GID: gid, Exe: "/usr/bin/sleep",
			Cgroup: "/user.slice/user-1000.slice/session-3.scope"},
		spi.ProcessInfo{PID: pid + 1, PPID: pid, Start: 701 + uint64(pid), Age: 5 * time.Minute, Comm: "worker", UID: uid, GID: gid, Exe: "/usr/bin/sleep"})
	if w.Procs.Snaps == nil {
		w.Procs.Snaps, w.Procs.Env = map[uint32]spi.ProcessSnapshot{}, map[uint32]map[string]string{}
	}
	w.Procs.Snaps[pid] = spi.ProcessSnapshot{Argv: []string{"sleep", "infinity"}, Cwd: cwd, Stdout: cwd + "/nohup.out", Stderr: cwd + "/nohup.out"}
	w.Procs.Env[pid] = map[string]string{"LANG": "C.UTF-8", "APP_MODE": "prod", "API_TOKEN": "t0ps3cret"}
	w.Procs.Listen = append(w.Procs.Listen, spi.Listener{Port: port, PID: pid + 1, UID: uid})
}

func adoptProcess(w *world.World, user string, pid uint32, name string, env ...string) (api.ServiceAdoptResult, error) {
	p := api.ServiceAdoptParams{Source: "process", Process: &api.ProcessRef{PID: pid}, Env: env, Name: name, DryRun: true}
	var dry, res api.ServiceAdoptResult
	if err := w.As(user, api.OpServiceAdopt, p, &dry); err != nil {
		return dry, err
	}
	p.DryRun, p.Preview, p.Process.Start = false, dry.Preview, dry.Process.Process.Start
	err := w.As(user, api.OpServiceAdopt, p, &res)
	return res, err
}

// A process started by hand in its service directory is offered as a
// candidate and handed over to a managed systemd service in one plan:
// the dry run shows the contract, the unit and the handover and changes
// nothing; the run stops the process tree and starts the unit.
func TestProcessAdopt(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	ops, err := w.Accounts.User("ops")
	if err != nil {
		t.Fatal(err)
	}
	dir := world.Root + "/services/papp"
	nohup(w, 4000, dir, ops.UID, ops.GID, 8080)
	var cands api.CandidatesResult
	w.Must("alice", api.OpServiceCandidates, api.Empty{}, &cands)
	i := slices.IndexFunc(cands.Candidates, func(c api.Candidate) bool { return c.Source == "process" })
	if i < 0 {
		t.Fatalf("no process candidate: %+v", cands)
	}
	if c := cands.Candidates[i]; c.Process.Process.PID != 4000 || !slices.Equal(c.Process.Tree, []uint32{4001}) ||
		!slices.Equal(c.Process.Ports, []int{8080}) || c.Process.User != "ops" || c.Blocked.Key != "" || c.Process.Env != nil {
		t.Fatalf("candidate: %+v %+v", c, c.Process)
	}

	p := api.ServiceAdoptParams{Source: "process", Process: &api.ProcessRef{PID: 4000}, Env: []string{"APP_MODE"}, Name: "papp", DryRun: true}
	var dry api.ServiceAdoptResult
	w.Must("alice", api.OpServiceAdopt, p, &dry)
	sd := dry.Spec.Runtime.Systemd
	if sd == nil || !slices.Equal(sd.Exec.Argv, []string{"/usr/bin/sleep", "infinity"}) || sd.Exec.Env["APP_MODE"] != api.RedactedValue || len(sd.Exec.Env) != 1 ||
		sd.Run.User != "ops" || sd.Unit.Name != "papp.service" || !slices.Equal(dry.Spec.ListenPorts, []int{8080}) ||
		dry.Process.Process.Start != 4700 || dry.Unit == "" || len(dry.Notes) != 3 || dry.Notes[1].Key != "result.adopt.note.output" || dry.Notes[1].Args["file"] != dir+"/nohup.out" {
		t.Fatalf("dry run: %+v\n%+v", dry, sd)
	}
	// the preview shows the variable's name, never its value (the host agent
	// reads it from the process when the adoption is sent)
	if b, _ := json.Marshal(dry); strings.Contains(string(b), "prod") || !strings.Contains(dry.Unit, "APP_MODE="+api.RedactedValue) {
		t.Fatalf("the preview carries an environment value: %s", b)
	}
	want := []api.Intent{api.IntentServiceRegister, api.IntentUnitDropinApply, api.IntentServiceEnable, api.IntentProcessStop, api.IntentServiceStart}
	if !slices.Equal(dry.Steps, want) {
		t.Fatalf("preview steps %v, want %v", dry.Steps, want)
	}
	if cands.Candidates[i].Process.Cgroup != "/user.slice/user-1000.slice/session-3.scope" {
		t.Fatalf("a candidate without its cgroup: %+v", cands.Candidates[i].Process)
	}
	if len(w.Procs.Stopped) != 0 {
		t.Fatal("the dry run stopped the process")
	}
	if err := w.As("alice", api.OpServiceShow, api.NameParams{Name: "papp"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("the dry run recorded the service: %v", err)
	}
	for env, code := range map[string]api.Code{"API_TOKEN": api.CodeSafetyCheck, "MISSING": api.CodeInvalid} {
		q := p
		q.Env = []string{env}
		if err := w.As("alice", api.OpServiceAdopt, q, nil); world.Code(err) != code {
			t.Errorf("keep %s: %v", env, err)
		}
	}
	if err := w.As("alice", api.OpServiceAdopt, api.ServiceAdoptParams{Source: "process", Process: &api.ProcessRef{PID: 4000}, Name: "other", DryRun: true}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("a process outside the service directory: %v", err)
	}
	if err := w.As("bob", api.OpServiceAdopt, p, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("bob adopts: %v", err)
	}

	res, err := adoptProcess(w, "alice", 4000, "papp", "APP_MODE")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(w.Procs.Stopped, []uint32{4000, 4001}) || res.OpID == "" {
		t.Fatalf("stopped %v, result %+v", w.Procs.Stopped, res)
	}
	var info api.ServiceInfo
	w.Must("alice", api.OpServiceStatus, api.NameParams{Name: "papp"}, &info)
	if info.Origin != "managed" || !info.Installed || info.Phase != "running" {
		t.Fatalf("handed over: %+v", info)
	}
	w.Must("alice", api.OpServiceStop, api.NameParams{Name: "papp"}, nil)
	w.Must("alice", api.OpServiceStart, api.NameParams{Name: "papp"}, nil)
}

// The handover's floor and rollback: a plan naming a process by a start
// time it no longer has is refused; a unit that does not come up rolls
// the plan back and the process is started again as it was; a process
// under a process manager, or of another account without a run-as
// approval, is not handed over.
func TestProcessHandoverRollback(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	ops, _ := w.Accounts.User("ops")
	nohup(w, 5000, world.Root+"/services/pfail", ops.UID, ops.GID, 8081)

	// the PID was reused between the dry run and the run
	p := api.ServiceAdoptParams{Source: "process", Process: &api.ProcessRef{PID: 5000}, Name: "pfail", DryRun: true}
	var dry api.ServiceAdoptResult
	w.Must("alice", api.OpServiceAdopt, p, &dry)
	w.Procs.Extra[0].Start++
	p.DryRun, p.Preview, p.Process.Start = false, dry.Preview, dry.Process.Process.Start
	if err := w.As("alice", api.OpServiceAdopt, p, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("a reused PID: %v", err)
	}
	w.Procs.Extra[0].Start--
	w.Must("alice", api.OpServiceCreate, api.ServiceCreateParams{ServiceSpec: api.ServiceSpec{Name: "probe",
		Runtime: api.RuntimeSpec{Kind: "systemd", Systemd: &api.SystemdSpec{Exec: api.ServiceExec{Argv: []string{"/usr/bin/sleep", "infinity"}}}}}}, nil)
	key := "ctl:process-expect"
	plan := api.Plan{RequestID: "req-" + key, Key: key, Subject: "probe", Steps: []api.Step{
		{Intent: api.IntentProcessStop, Target: "probe", Expect: "5000:1", Payload: []byte(`{"env":[]}`)}}}
	if err := w.Daemon(api.OpPlanApply, plan, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("a plan naming another start time: %v", err)
	}

	// the unit does not come up: rolled back, the process started again
	w.Units.FailOnce["start pfail.service"] = true
	if _, err := adoptProcess(w, "alice", 5000, "pfail", "APP_MODE"); err == nil {
		t.Fatal("a handover whose unit fails committed")
	}
	if !slices.Equal(w.Procs.Stopped, []uint32{5000, 5001}) {
		t.Fatalf("stopped %v", w.Procs.Stopped)
	}
	want := "respawn airctl-respawn-pfail-5000.service /usr/bin/sleep infinity"
	if !slices.Contains(w.Units.Calls, want) {
		t.Fatalf("not started again: %v", w.Units.Calls)
	}
	if err := w.As("alice", api.OpServiceShow, api.NameParams{Name: "pfail"}, nil); world.Code(err) != api.CodeNotFound {
		t.Fatalf("a rolled back handover left its record: %v", err)
	}

	// under a process manager
	w.Procs.Extra = append(w.Procs.Extra, spi.ProcessInfo{PID: 6000, PPID: 1, Start: 1, Age: time.Hour, Comm: "supervisord", Exe: "/usr/bin/python3"})
	nohup(w, 6001, world.Root+"/services/psup", ops.UID, ops.GID, 8082)
	w.Procs.Extra[len(w.Procs.Extra)-2].PPID = 6000
	if _, err := adoptProcess(w, "alice", 6001, "psup"); world.Code(err) != api.CodeSafetyCheck || !strings.Contains(err.Error(), "err.detail.plan.process_cannot_be_adopted") {
		t.Fatalf("a supervised process: %v", err)
	}

	// another account: the dry run says what is missing, the run is denied
	carol := w.Accounts.AddUser("carol")
	nohup(w, 7000, world.Root+"/services/pcarol", carol.UID, carol.GID, 8083)
	p = api.ServiceAdoptParams{Source: "process", Process: &api.ProcessRef{PID: 7000}, Name: "pcarol", DryRun: true}
	w.Must("alice", api.OpServiceAdopt, p, &dry)
	if len(dry.Notes) == 0 || dry.Notes[0].Key != "result.adopt.note.need_grant" {
		t.Fatalf("dry run notes: %v", dry.Notes)
	}
	if _, err := adoptProcess(w, "alice", 7000, "pcarol"); world.Code(err) != api.CodeDenied {
		t.Fatalf("another account: %v", err)
	}
}
