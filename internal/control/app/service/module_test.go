package service

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/reconcile"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/cfgver"
)

// trace is the order things happen in across the fakes.
type trace []string

func (t *trace) add(f string, a ...any) { *t = append(*t, fmt.Sprintf(f, a...)) }

// repo is ctl.db in memory: service records, grants, pending changes.
type repo struct {
	log      *trace
	services map[string]svc.Record
	apps     map[string]svc.Grants
	pending  map[string]port.Pending
	queue    map[port.Redelivery]bool // CreatedAt 0
	cfgvers  []port.ConfigVersion
}

func (r *repo) ListConfigVersions(domain, target string, f port.ConfigVersionFilter) (port.ConfigVersionPage, error) {
	if !cfgver.ValidDomain(cfgver.Domain(domain)) {
		return port.ConfigVersionPage{}, fault.Invalid
	}
	limit := cfgver.ClampLimit(f.Limit)
	var matching []port.ConfigVersion
	for i := len(r.cfgvers) - 1; i >= 0; i-- {
		v := r.cfgvers[i]
		if v.Domain != domain || v.Target != target {
			continue
		}
		if f.Path != "" && v.Path != f.Path {
			continue
		}
		matching = append(matching, v)
	}
	total := len(matching)
	out := []port.ConfigVersion{}
	for _, v := range matching {
		if f.BeforeRevision > 0 && v.Revision >= f.BeforeRevision {
			continue
		}
		v.Text = ""
		out = append(out, v)
	}
	hasMore := false
	nextBefore := 0
	if len(out) > limit {
		hasMore = true
		out = out[:limit]
		nextBefore = out[len(out)-1].Revision
	}
	return port.ConfigVersionPage{Versions: out, Total: total, HasMore: hasMore, NextBefore: nextBefore}, nil
}

func (r *repo) GetConfigVersion(domain, target string, revision int) (port.ConfigVersion, error) {
	if !cfgver.ValidDomain(cfgver.Domain(domain)) {
		return port.ConfigVersion{}, fault.Invalid
	}
	for i := len(r.cfgvers) - 1; i >= 0; i-- {
		if v := r.cfgvers[i]; v.Domain == domain && v.Target == target && (revision == 0 || v.Revision == revision) {
			return v, nil
		}
	}
	return port.ConfigVersion{}, fault.User(fault.NotFound, "err.detail.service.compose_version", map[string]string{"version": fmt.Sprint(revision)}, "config version %d", revision)
}

func (r *repo) LatestConfigVersion(domain, target, path string) (port.ConfigVersion, bool, error) {
	if !cfgver.ValidDomain(cfgver.Domain(domain)) {
		return port.ConfigVersion{}, false, fault.Invalid
	}
	for i := len(r.cfgvers) - 1; i >= 0; i-- {
		v := r.cfgvers[i]
		if v.Domain == domain && v.Target == target && (path == "" || v.Path == path) {
			return v, true, nil
		}
	}
	return port.ConfigVersion{}, false, nil
}

func (r *repo) AddConfigVersion(v port.ConfigVersion) (int, error) {
	if !cfgver.ValidDomain(cfgver.Domain(v.Domain)) {
		return 0, fault.Invalid
	}
	v.Revision = 1
	for _, o := range r.cfgvers {
		if o.Domain == v.Domain && o.Target == v.Target && o.Revision >= v.Revision {
			v.Revision = o.Revision + 1
		}
	}
	r.cfgvers = append(r.cfgvers, v)
	return v.Revision, nil
}

func (r *repo) GetService(name string) (svc.Record, error) {
	if rec, ok := r.services[name]; ok {
		return rec, nil
	}
	return svc.Record{}, fault.User(fault.NotFound, "err.detail.service.service", map[string]string{"service": fmt.Sprint(name)}, "service %s", name)
}
func (r *repo) ListServices() ([]svc.Record, error) {
	var out []svc.Record
	for _, rec := range r.services {
		out = append(out, rec)
	}
	return out, nil
}
func (r *repo) PutService(rec svc.Record, expect int64) error {
	if cur, ok := r.services[rec.Name()]; (ok && cur.Revision != expect) || (!ok && expect != 0) {
		return fault.User(fault.Conflict, "err.detail.service.revision", nil, "revision")
	}
	rec.Revision = expect + 1
	r.services[rec.Name()] = rec
	r.log.add("put %s", rec.Name())
	return nil
}
func (r *repo) DeleteService(name string, expect int64) error {
	if cur, ok := r.services[name]; !ok || cur.Revision != expect {
		return fault.User(fault.Conflict, "err.detail.service.revision", nil, "revision")
	}
	delete(r.services, name)
	delete(r.apps, name)
	r.log.add("delete %s", name)
	return nil
}
func (r *repo) Grants(name string) (svc.Grants, error) {
	if a, ok := r.apps[name]; ok {
		return a, nil
	}
	return svc.Grants{}, nil
}
func (r *repo) PutGrant(a svc.Grant) error {
	if r.apps[a.Service] == nil {
		r.apps[a.Service] = svc.Grants{}
	}
	r.apps[a.Service][a.Kind] = a
	return nil
}
func (r *repo) DeleteGrant(name, kind string) error { delete(r.apps[name], kind); return nil }
func (r *repo) PutPending(p port.Pending) error {
	r.pending[p.RequestID] = p
	r.log.add("pending %s", p.RequestID)
	return nil
}
func (r *repo) GetPending(id string) (port.Pending, error) {
	if p, ok := r.pending[id]; ok {
		return p, nil
	}
	return port.Pending{}, fault.NotFound
}
func (r *repo) DeletePending(id string) error {
	delete(r.pending, id)
	r.log.add("unpending %s", id)
	return nil
}

// GetSecret: every secret exists at version 1.
func (r *repo) GetSecret(name string) (port.SecretMeta, error) {
	return port.SecretMeta{Name: name, Current: 1}, nil
}
func (r *repo) ListDrift() ([]reconcile.State, error) { return nil, nil }

func (r *repo) ListRedeliveries() ([]port.Redelivery, error) {
	var out []port.Redelivery
	for q := range r.queue {
		out = append(out, q)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Service < out[j].Service })
	return out, nil
}
func (r *repo) DeleteRedelivery(q port.Redelivery) error {
	delete(r.queue, q)
	return nil
}
func (r *repo) AppendEvent(port.Event) (bool, error)                 { return true, nil }
func (r *repo) ListEvents(int64, int) ([]port.Event, error)          { return nil, nil }
func (r *repo) LatestEvents(int64, int64, int) ([]port.Event, error) { return nil, nil }
func (r *repo) Read(_ context.Context, fn func(Repo) error) error    { return fn(r) }
func (r *repo) Write(_ context.Context, fn func(Repo) error) error   { return fn(r) }

// planner follows control/app/machine.Planner.Change: pending first, then
// the plan; a rolled-back plan drops the pending change, a committed one
// is finished.
type planner struct {
	store    *repo
	log      *trace
	plans    [][]api.Step
	rollback bool
}

func (p *planner) Change(c *module.Call, f module.Finisher, kind string, data []byte, _ string, _ int64, steps ...api.Step) (api.PlanStatus, error) {
	if err := p.store.PutPending(port.Pending{RequestID: c.RequestID, Kind: kind, Data: data}); err != nil {
		return api.PlanStatus{}, err
	}
	p.plans = append(p.plans, steps)
	if p.rollback {
		p.log.add("rolled back %s", c.RequestID)
		_ = p.store.DeletePending(c.RequestID)
		return api.PlanStatus{State: "rolled_back"}, api.ErrorText(api.CodeCommandFailed, api.Detail("err.detail.command_failed"), "step failed")
	}
	p.log.add("committed %s", c.RequestID)
	return api.PlanStatus{State: "committed"}, f.Finish(c.Ctx, c.RequestID, data)
}

func (p *planner) last() []string {
	var out []string
	for _, s := range p.plans[len(p.plans)-1] {
		out = append(out, string(s.Intent))
	}
	return out
}

type events struct{ log *trace }

func (e events) Publish(_ context.Context, kind, subject, _ string) {
	e.log.add("event %s %s", kind, subject)
}
func (e events) Append(_ port.EventRepo, kind, subject, _ string) error {
	e.log.add("event %s %s", kind, subject)
	return nil
}
func (e events) Published(string) {}

// machine is the host agent: every registered service is observed as obs
// says (absent: no unit yet), units listed in units exist.
type machine struct {
	obs   map[string]api.ServiceObservation
	units map[string]bool
	// hostRoots, when set, replace the default roots state.host answers.
	hostRoots []api.ServiceRoot
	// runtimes, when set, replaces the default all-ready probe used by
	// host-capability probing in module tests.
	runtimes *api.RuntimeListResult
}

func (m *machine) ServiceState(_ context.Context, p api.StateServiceParams) (api.StateServiceResult, error) {
	var out api.StateServiceResult
	for _, n := range p.Names {
		o, ok := m.obs[n]
		if !ok {
			o = observed("absent", "")
		}
		o.Name = n
		out.Services = append(out.Services, o)
	}
	return out, nil
}
func (m *machine) UnitState(_ context.Context, p api.StateUnitsParams) (api.StateUnitsResult, error) {
	var out api.StateUnitsResult
	for _, u := range p.Units {
		out.Units = append(out.Units, api.UnitFact{Unit: u, Present: m.units[u]})
	}
	return out, nil
}
func (m *machine) Logs(context.Context, api.StateLogsParams) (api.LogsResult, error) {
	return api.LogsResult{Lines: []api.LogLine{}}, nil
}
func (m *machine) Collect(context.Context, api.StateCollectParams) (api.StateCollectResult, error) {
	return api.StateCollectResult{Items: []api.Collected{}}, nil
}

func (m *machine) Stats(context.Context, api.StateStatsParams) (api.Sample, error) {
	return api.Sample{}, nil
}

// Candidates offers every unit in units.
func (m *machine) Candidates(context.Context) (api.CandidatesResult, error) {
	out := api.CandidatesResult{Candidates: []api.Candidate{}}
	for u := range m.units {
		out.Candidates = append(out.Candidates, api.Candidate{Source: "unit", Ref: api.RuntimeRef{Kind: "systemd", Systemd: &api.SystemdRef{Unit: u}}})
	}
	return out, nil
}

// observed is a systemd service in phase (absent: no unit yet) with what the host agent
// allows in that phase.
func observed(phase, digest string) api.ServiceObservation {
	allowed := map[string][]string{"start": {"stopped", "failed"}, "stop": {"running", "starting"}, "restart": {"running", "failed"},
		"reload": {"running"}, "enable": {phase}, "disable": {phase}}
	caps := api.Capabilities{Ops: map[string]api.Support{}, Read: map[string]api.Support{"logs": {OK: true}}}
	for a, in := range allowed {
		caps.Ops[a] = api.Support{OK: slices.Contains(in, phase), Reason: api.Detail("err.detail.service.not_while_phase", "phase", phase)}
		if caps.Ops[a].OK {
			caps.Ops[a] = api.Support{OK: true}
		}
	}
	return api.ServiceObservation{Present: phase != "absent", Runtime: "systemd", Phase: phase, ArtifactDigest: digest, Capabilities: caps,
		Native: api.ServiceNative{Systemd: &api.SystemdNative{LoadState: "loaded"}}}
}

// adopt adopts unit as name: a dry run, then the run with its preview.
func (w *world) adopt(name, unit string) error {
	p := &api.ServiceAdoptParams{Source: "unit", Ref: api.RuntimeRef{Kind: "systemd", Systemd: &api.SystemdRef{Unit: unit}}, Name: name, DryRun: true}
	r, err := w.call(api.OpServiceAdopt, p)
	if err != nil {
		return err
	}
	p.DryRun, p.Preview = false, r.(api.ServiceAdoptResult).Preview
	_, err = w.call(api.OpServiceAdopt, p)
	return err
}
func (m *machine) Process(context.Context, api.StateProcessParams) (api.ProcessSnapshot, error) {
	return api.ProcessSnapshot{}, fault.User(fault.Unsupported, "err.detail.service.module_tests_processes", nil, "the module tests have no processes")
}

func (m *machine) Ext(context.Context, api.ExtCall) (api.ExtAnswer, error) {
	return api.ExtAnswer{}, fault.User(fault.Unsupported, "err.detail.service.module_tests_extensions", nil, "the module tests have no extensions")
}

func (m *machine) Runtimes(context.Context) (api.RuntimeListResult, error) {
	if m.runtimes != nil {
		return *m.runtimes, nil
	}
	return api.RuntimeListResult{Runtimes: map[string]api.RuntimeStatus{
		"systemd": {State: "ready"},
		"docker":  {State: "ready"},
		"kube":    {State: "ready"},
	}}, nil
}

func (m *machine) Object(context.Context, api.StateObjectParams) (api.StateObjectResult, error) {
	return api.StateObjectResult{}, fault.User(fault.Unsupported, "err.detail.service.module_tests_runtime_objects", nil, "the module tests have no runtime objects")
}

// roots are the host's service roots: the builtin default one and an
// operator's managed root at a path of its own, laid out by group.
func (m *machine) roots() []api.ServiceRoot {
	if m.hostRoots != nil {
		return m.hostRoots
	}
	return []api.ServiceRoot{{Name: "services", Path: "/aircreach/services", Pattern: "{service}", Mode: "managed", MonitorDefault: true, Default: true, Builtin: true},
		{Name: "apps", Path: "/aircreach/teams/apps", Pattern: "{group}/{service}", Mode: "managed"}}
}

func (m *machine) Host(context.Context) (api.StateHostResult, error) {
	return api.StateHostResult{Root: "/aircreach", OpsUser: "ops", OpsGroup: "ops", CredExec: "/usr/local/bin/airctl", ServiceBackups: "/aircreach/.airctl/backups/services", ServiceSecrets: "/aircreach/.airctl/secrets/services"}, nil
}

func (m *machine) Roots(context.Context) (api.StateRootsResult, error) {
	return api.StateRootsResult{Roots: m.roots()}, nil
}

func (m *machine) BackupReadRange(context.Context, string, string, int64, int64) ([]byte, int64, error) {
	return nil, 0, fault.User(fault.NotFound, "err.detail.service.no_backup", nil, "no backup")
}

// Exec echoes the session's input until EOF, then exits 0.
func (m *machine) Exec(_ context.Context, call api.ExecCall, recv func() (api.SessionInput, error), emit func(api.ExecFrame) error) (api.ExecFrame, error) {
	fin := api.ExecFrame{Ended: api.SessionExited}
	if err := emit(api.ExecFrame{Container: "c-" + call.Service}); err != nil {
		return fin, err
	}
	for {
		in, err := recv()
		if err != nil {
			return api.ExecFrame{Ended: api.SessionClient}, nil
		}
		if len(in.Data) > 0 {
			fin.BytesIn += int64(len(in.Data))
			fin.BytesOut += int64(len(in.Data))
			if err := emit(api.ExecFrame{Data: in.Data}); err != nil {
				return fin, err
			}
		}
		if in.EOF {
			zero := 0
			fin.Exit = &zero
			return fin, nil
		}
	}
}

type clock struct{}

func (clock) Now() time.Time { return time.Unix(1_800_000_000, 0) }

type world struct {
	t     *testing.T
	log   *trace
	store *repo
	plans *planner
	mach  *machine
	m     *Module
	seq   int
}

func newWorld(t *testing.T) *world {
	log := &trace{}
	st := &repo{log: log, services: map[string]svc.Record{}, apps: map[string]svc.Grants{}, pending: map[string]port.Pending{}}
	pl := &planner{store: st, log: log}
	ma := &machine{obs: map[string]api.ServiceObservation{}, units: map[string]bool{}}
	m := &Module{Env: module.Env{Clock: clock{}, IDs: &ids{}}, Store: st, Planner: pl, Machine: ma, Events: events{log}}
	return &world{t: t, log: log, store: st, plans: pl, mach: ma, m: m}
}

// call runs op with params as an authorized request.
func (w *world) call(op api.Op, params any) (any, error) {
	w.t.Helper()
	for _, d := range w.m.Ops() {
		if d.Op == op {
			w.seq++
			return d.Handler(&module.Call{Ctx: context.Background(), RequestID: fmt.Sprintf("r%d", w.seq), Params: params})
		}
	}
	w.t.Fatalf("no op %s", op)
	return nil, nil
}

func (w *world) must(op api.Op, params any) {
	w.t.Helper()
	if _, err := w.call(op, params); err != nil {
		w.t.Fatalf("%s: %v", op, err)
	}
}

var ops = svc.Identity{User: "ops", Group: "ops"}

func spec(name string) svc.Spec {
	s := svc.Spec{Name: name, Runtime: svc.RuntimeSpec{Kind: svc.RuntimeSystemd, Systemd: &svc.SystemdSpec{Exec: svc.Exec{Argv: []string{"bin/" + name, "--port", "8080"}}}}}
	s.Normalize(svc.OriginManaged, svc.Defaults{Ops: ops, Home: "services"})
	return s
}

// put stores a record directly (revision 1).
func (w *world) put(rec svc.Record) {
	w.t.Helper()
	if err := w.store.PutService(rec, 0); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) record(name string) svc.Record {
	w.t.Helper()
	rec, ok := w.store.services[name]
	if !ok {
		w.t.Fatalf("no record %s", name)
	}
	return rec
}

func expectSteps(t *testing.T, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("%s: steps %v, want %v", what, got, want)
	}
}

// Every write sends one plan whose steps are in order, and every plan
// re-registers (or forgets) the service so the host agent's registry follows
// the record.
func TestWritePlanStepOrder(t *testing.T) {
	w := newWorld(t)
	reg, forget := string(api.IntentServiceRegister), string(api.IntentServiceForget)
	w.must(api.OpServiceCreate, &api.ServiceCreateParams{ServiceSpec: SpecToAPI(spec("web"))})
	expectSteps(t, "create", w.plans.last(), reg)
	up := spec("web")
	up.Runtime.Systemd.Exec.Argv = []string{"bin/web", "--port", "9090"}
	w.must(api.OpServiceUpdate, &api.ServiceUpdateParams{Spec: SpecToAPI(up)})
	expectSteps(t, "update", w.plans.last(), reg)
	w.must(api.OpServiceDesiredStateSet, &api.ServiceSetDesiredParams{Name: "web", Desired: api.DesiredState{State: svc.RunStopped, Enabled: svc.Bool(true), Policy: svc.PolicyReport}})
	expectSteps(t, "set-desired", w.plans.last(), reg)
	w.must(api.OpServiceInstall, &api.NameParams{Name: "web"})
	expectSteps(t, "install", w.plans.last(), reg, string(api.IntentUnitDropinApply), string(api.IntentServiceEnable), string(api.IntentServiceStart))
	w.mach.obs["web"] = observed("running", w.record("web").ArtifactDigest)
	w.must(api.OpServiceInstall, &api.NameParams{Name: "web"})
	expectSteps(t, "reinstall of a running unit", w.plans.last(), reg, string(api.IntentUnitDropinApply), string(api.IntentServiceEnable), string(api.IntentServiceRestart))
	w.must(api.OpServiceRestart, &api.NameParams{Name: "web"})
	expectSteps(t, "restart (desired unchanged)", w.plans.last(), reg, string(api.IntentServiceRestart))
	w.must(api.OpServiceStop, &api.NameParams{Name: "web"})
	expectSteps(t, "stop (desired changes)", w.plans.last(), reg, string(api.IntentServiceStop))
	w.mach.obs["web"] = observed("stopped", w.record("web").ArtifactDigest)
	w.must(api.OpServiceUninstall, &api.ServiceUninstallParams{Name: "web"})
	expectSteps(t, "uninstall", w.plans.last(), string(api.IntentServiceStop), string(api.IntentServiceDisable), string(api.IntentUnitDropinRemove), reg)
	w.must(api.OpServiceDelete, &api.NameParams{Name: "web"})
	expectSteps(t, "delete", w.plans.last(), forget)
	w.must(api.OpServiceRegister, &api.ServiceRegisterParams{Name: "ext", Ref: api.RuntimeRef{Kind: "systemd", Systemd: &api.SystemdRef{Unit: "ext.service"}}, Paths: []string{"/opt/ext"}})
	expectSteps(t, "register", w.plans.last(), reg)
	w.must(api.OpServiceCreate, &api.ServiceCreateParams{ServiceSpec: SpecToAPI(spec("app"))})
	w.mach.units["vendor.service"] = true
	if err := w.adopt("app", "vendor.service"); err != nil {
		t.Fatal(err)
	}
	expectSteps(t, "adopt", w.plans.last(), reg)
	for i, p := range w.plans.plans {
		if !slices.ContainsFunc(p, func(s api.Step) bool {
			return s.Intent == api.IntentServiceRegister || s.Intent == api.IntentServiceForget
		}) {
			t.Fatalf("plan %d has neither register nor forget: %v", i, p)
		}
	}
}

// The pending change is written before the plan, the record is
// committed by the Finisher after the plan committed (with the pending
// row deleted in the same transaction), and the event follows.
func TestPendingFinishEventOrder(t *testing.T) {
	w := newWorld(t)
	w.must(api.OpServiceCreate, &api.ServiceCreateParams{ServiceSpec: SpecToAPI(spec("web"))})
	want := []string{"pending r1", "committed r1", "put web", "unpending r1", "event service.created web"}
	if !slices.Equal(*w.log, want) {
		t.Fatalf("order %v, want %v", *w.log, want)
	}
	// a second Finish of the same request (Settle after a crash) is a no-op
	if err := w.m.Finish(context.Background(), "r1", nil); err != nil || len(*w.log) != len(want) {
		t.Fatalf("repeated finish: %v %v", err, *w.log)
	}
}

// A rolled-back plan leaves no business data: no record, no pending
// change, no event.
func TestRolledBackPlanWritesNothing(t *testing.T) {
	w := newWorld(t)
	w.plans.rollback = true
	if _, err := w.call(api.OpServiceCreate, &api.ServiceCreateParams{ServiceSpec: SpecToAPI(spec("web"))}); err == nil {
		t.Fatal("create succeeded on a rolled-back plan")
	}
	w.plans.rollback = false
	w.put(svc.Record{Spec: spec("db"), Origin: svc.OriginManaged})
	before := w.record("db")
	w.plans.rollback = true
	if _, err := w.call(api.OpServiceInstall, &api.NameParams{Name: "db"}); err == nil {
		t.Fatal("install succeeded on a rolled-back plan")
	}
	if _, ok := w.store.services["web"]; ok {
		t.Fatal("rolled-back create stored a record")
	}
	if got := w.record("db"); got.Installed || got.Revision != before.Revision {
		t.Fatalf("rolled-back install changed the record: %+v", got)
	}
	if len(w.store.pending) != 0 {
		t.Fatalf("pending left: %v", w.store.pending)
	}
	for _, l := range *w.log {
		if strings.HasPrefix(l, "event ") {
			t.Fatalf("event published for a rolled-back plan: %v", *w.log)
		}
	}
}

// install refuses an exception whose grant no longer matches the
// contract, and sends nothing to the host agent.
func TestInstallRefusesStaleApproval(t *testing.T) {
	w := newWorld(t)
	s := spec("web")
	s.Runtime.Systemd.Run = svc.RunIdentity{User: "web", Group: "web"}
	w.put(svc.Record{Spec: s, Origin: svc.OriginManaged})
	if _, err := w.call(api.OpServiceInstall, &api.NameParams{Name: "web"}); fault.KindOf(err) != fault.Denied {
		t.Fatalf("install without grant: %v", err)
	}
	_ = w.store.PutGrant(svc.Grant{Service: "web", Kind: svc.GrantRunAs, SpecDigest: "stale"})
	_, err := w.call(api.OpServiceInstall, &api.NameParams{Name: "web"})
	if fault.KindOf(err) != fault.Denied || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("install with a stale grant: %v", err)
	}
	if len(w.plans.plans) != 0 {
		t.Fatalf("a plan was sent: %v", w.plans.plans)
	}
	_ = w.store.PutGrant(svc.Grant{Service: "web", Kind: svc.GrantRunAs, SpecDigest: svc.Digest(s)})
	w.must(api.OpServiceInstall, &api.NameParams{Name: "web"})
	if !w.record("web").Installed {
		t.Fatal("install with a matching grant did not install")
	}
}

// Writes and install refuse an unsafe stored contract; reads list it.
func TestUnsafeContractRefusedOnWriteNotRead(t *testing.T) {
	w := newWorld(t)
	s := spec("web")
	s.Runtime.Systemd.Exec.Env = map[string]string{"API_TOKEN": "plaintext"}
	w.put(svc.Record{Spec: s, Origin: svc.OriginManaged})
	w.put(svc.Record{Spec: spec("ok"), Origin: svc.OriginManaged})
	if _, err := w.call(api.OpServiceInstall, &api.NameParams{Name: "web"}); fault.KindOf(err) != fault.SafetyCheck {
		t.Fatalf("install of an unsafe contract: %v", err)
	}
	w.mach.units["vendor.service"] = true
	if err := w.adopt("web", "vendor.service"); fault.KindOf(err) != fault.SafetyCheck {
		t.Fatalf("adopt onto an unsafe contract: %v", err)
	}
	if _, err := w.call(api.OpServiceUpdate, &api.ServiceUpdateParams{Spec: SpecToAPI(s)}); err == nil {
		t.Fatal("update kept an unsafe contract")
	}
	res, err := w.call(api.OpServiceList, &api.Empty{})
	if err != nil || len(res.(api.ServiceListResult).Services) != 2 {
		t.Fatalf("list with an unsafe record: %v %+v", err, res)
	}
	if _, err := w.call(api.OpServiceShow, &api.NameParams{Name: "web"}); err != nil {
		t.Fatalf("show of an unsafe record: %v", err)
	}
}

// uninstall of a managed service stops and disables the unit before the
// drop-in goes; an adopted unit keeps running (restarted on its vendor
// settings) and the record becomes a managed one, not installed.
func TestUninstallManagedAndAdopted(t *testing.T) {
	w := newWorld(t)
	w.put(svc.Record{Spec: spec("web"), Origin: svc.OriginManaged, Installed: true, ArtifactDigest: "d1"})
	w.mach.obs["web"] = observed("running", "d1")
	w.must(api.OpServiceUninstall, &api.ServiceUninstallParams{Name: "web"})
	expectSteps(t, "managed", w.plans.last(), string(api.IntentServiceStop), string(api.IntentServiceDisable), string(api.IntentUnitDropinRemove), string(api.IntentServiceRegister))
	if p := w.plans.plans[0]; p[2].Expect != "d1" {
		t.Fatalf("drop-in removal does not expect the installed digest: %+v", p[2])
	}
	if r := w.record("web"); r.Installed || r.ArtifactDigest != "" || r.Origin != svc.OriginManaged {
		t.Fatalf("managed after uninstall: %+v", r)
	}

	a := spec("app")
	a.Runtime.Systemd.Unit.Name = "vendor.service"
	w.put(svc.Record{Spec: a, Origin: svc.OriginAdopted, Installed: true, ArtifactDigest: "d2"})
	w.mach.obs["app"] = observed("running", "d2")
	yes := true
	w.must(api.OpServiceUninstall, &api.ServiceUninstallParams{Name: "app", Restart: &yes})
	expectSteps(t, "adopted, running", w.plans.last(), string(api.IntentUnitDropinRemove), string(api.IntentServiceRestart), string(api.IntentServiceRegister))
	r := w.record("app")
	if r.Installed || r.Origin != svc.OriginManaged || r.UnitName() != "app.service" {
		t.Fatalf("adopted after uninstall: %+v", r)
	}

	b := spec("idle")
	b.Runtime.Systemd.Unit.Name = "idle-vendor.service"
	w.put(svc.Record{Spec: b, Origin: svc.OriginAdopted, Installed: true, ArtifactDigest: "d3"})
	w.mach.obs["idle"] = observed("stopped", "d3")
	w.must(api.OpServiceUninstall, &api.ServiceUninstallParams{Name: "idle", Restart: &yes})
	expectSteps(t, "adopted, stopped", w.plans.last(), string(api.IntentUnitDropinRemove), string(api.IntentServiceRegister))

}

// The restart choice (D-11): an adopted unit needs it (AIR-INVALID
// without, nothing planned); with false a running adopted unit is not
// restarted; a managed unit refuses true.
func TestUninstallRestartChoice(t *testing.T) {
	w := newWorld(t)
	yes, no := true, false
	a := spec("app")
	a.Runtime.Systemd.Unit.Name = "vendor.service"
	w.put(svc.Record{Spec: a, Origin: svc.OriginAdopted, Installed: true, ArtifactDigest: "d2"})
	w.mach.obs["app"] = observed("running", "d2")
	n := len(w.plans.plans)
	if _, err := w.call(api.OpServiceUninstall, &api.ServiceUninstallParams{Name: "app"}); fault.KindOf(err) != fault.Invalid || len(w.plans.plans) != n {
		t.Fatalf("adopted without a choice: %v", err)
	}
	w.must(api.OpServiceUninstall, &api.ServiceUninstallParams{Name: "app", Restart: &no})
	expectSteps(t, "adopted, running, no restart", w.plans.last(), string(api.IntentUnitDropinRemove), string(api.IntentServiceRegister))
	w.put(svc.Record{Spec: spec("web"), Origin: svc.OriginManaged, Installed: true, ArtifactDigest: "d1"})
	w.mach.obs["web"] = observed("running", "d1")
	if _, err := w.call(api.OpServiceUninstall, &api.ServiceUninstallParams{Name: "web", Restart: &yes}); fault.KindOf(err) != fault.Invalid {
		t.Fatalf("managed with restart: %v", err)
	}
	w.must(api.OpServiceUninstall, &api.ServiceUninstallParams{Name: "web", Restart: &no})
}

// A rotated secret is re-delivered to the installed services its rotation
// queued, once, each entry as its own request: the queue entry goes with
// the record of the new version, and an entry with nothing to do (the
// service does not use the secret) is dropped.
func TestRedeliverRotatedSecret(t *testing.T) {
	w := newWorld(t)
	w.m.Requests = direct{t, w.m}
	s := spec("web")
	s.Runtime.Systemd.Credentials = []svc.Credential{{Name: "tok", Ref: "secret://tok", Deliver: "file"}}
	w.put(svc.Record{Spec: s, Origin: svc.OriginManaged, Installed: true, ArtifactDigest: "old"})
	w.put(svc.Record{Spec: spec("other"), Origin: svc.OriginManaged, Installed: true, ArtifactDigest: "x"})
	w.mach.obs["web"] = observed("running", "old")
	w.store.queue = map[port.Redelivery]bool{{Secret: "tok", Service: "web"}: true, {Secret: "tok", Service: "other"}: true, {Secret: "else", Service: "web"}: true}
	if err := w.m.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(w.plans.plans) != 1 {
		t.Fatalf("plans %d, want 1 (only web uses tok)", len(w.plans.plans))
	}
	expectSteps(t, "redeliver", w.plans.last(), string(api.IntentServiceRegister), string(api.IntentUnitDropinApply), string(api.IntentServiceRestart))
	if p := w.plans.plans[0]; p[1].Expect != "old" {
		t.Fatalf("drop-in apply does not expect the installed digest: %+v", p[1])
	}
	if len(w.store.queue) != 0 {
		t.Fatalf("queue after re-delivery %v", w.store.queue)
	}
	if err := w.m.Resume(context.Background()); err != nil || len(w.plans.plans) != 1 {
		t.Fatalf("repeat re-delivered again: %v, %d plans", err, len(w.plans.plans))
	}
}

// direct runs the module's own service.redeliver requests in place,
// checking they are made as the rotation's principal.
type direct struct {
	t *testing.T
	m *Module
}

func (d direct) Dispatch(ctx context.Context, caller module.Caller, id string, req api.Request, send func(api.Response) bool) {
	if caller.Internal() != module.RotationPrincipal || req.Op != api.OpServiceRedeliver || id == "" {
		d.t.Fatalf("re-delivery dispatched as %+v op %s id %q", caller, req.Op, id)
	}
	var p api.ServiceRedeliverParams
	if err := json.Unmarshal(req.Params, &p); err != nil {
		d.t.Fatal(err)
	}
	_, err := d.m.redeliverOne(module.TypedCall[api.ServiceRedeliverParams]{Call: &module.Call{Ctx: ctx, Caller: caller, RequestID: id}, Params: &p})
	var e *api.Error
	if err != nil {
		e = module.APIError(err)
	}
	send(api.Response{Error: e})
}

// ids numbers the module's own request ids.
type ids struct{ n int }

func (i *ids) New() string { i.n++; return "id-" + strconv.Itoa(i.n) }

func (i *ids) Token() string { return i.New() }

func (i *ids) Secret(n int) []byte { return make([]byte, n) }

// TestStatusItemsFilterPortsAcrossJSONRoundTrip verifies that Track B1b
// preserves attributed listening_ports for both systemd and Docker services
// across a remote Spoke JSON round-trip while dropping unauthorized and
// unattributed sockets.
func TestStatusItemsFilterPortsAcrossJSONRoundTrip(t *testing.T) {
	orig := api.StatusResult{
		Services: []api.ServiceInfo{
			{Name: "pub-sd", Ref: api.RuntimeRef{Kind: "systemd", Systemd: &api.SystemdRef{Unit: "pub-sd.service"}}, Ports: []int{8080}, ListeningPorts: []int{8081}},
			{Name: "pub-dk", Ref: api.RuntimeRef{Kind: "docker", Docker: &api.DockerRef{Name: "pub-dk"}}, Ports: []int{3000}, ListeningPorts: []int{3000}},
			{Name: "sec-sd", Ref: api.RuntimeRef{Kind: "systemd", Systemd: &api.SystemdRef{Unit: "sec-sd.service"}}, Ports: []int{9090}, ListeningPorts: []int{9091}},
		},
		Ports: []int{22, 3000, 8081, 9091},
	}
	raw, err := json.Marshal(orig)
	if err != nil {
		t.Fatal(err)
	}
	var decoded api.StatusResult
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	items := (&Module{}).statusItems()
	got := items.Keep(decoded, func(name string) bool { return name != "sec-sd" }).(api.StatusResult)
	if len(got.Services) != 2 {
		t.Fatalf("expected 2 kept services, got %+v", got.Services)
	}
	if !slices.Equal(got.Ports, []int{3000, 8081}) {
		t.Fatalf("expected ports [3000 8081], got %v", got.Ports)
	}
}
