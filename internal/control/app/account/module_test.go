package account

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

type trace []string

func (t *trace) add(f string, a ...any) { *t = append(*t, fmt.Sprintf(f, a...)) }

// repo is ctl.db in memory.
type repo struct {
	log     *trace
	users   map[string]port.HostAccount
	groups  map[string]bool
	pending map[string]port.Pending
}

func (r *repo) ListHostAccounts() ([]port.HostAccount, error) {
	var out []port.HostAccount
	for _, a := range r.users {
		out = append(out, a)
	}
	return out, nil
}
func (r *repo) GetHostAccount(n string) (port.HostAccount, error) {
	if a, ok := r.users[n]; ok {
		return a, nil
	}
	return port.HostAccount{}, fault.NotFound
}
func (r *repo) PutHostAccount(a port.HostAccount) error {
	r.users[a.Name] = a
	r.log.add("put %s", a.Name)
	return nil
}
func (r *repo) DeleteHostAccount(n string) error {
	delete(r.users, n)
	r.log.add("delete %s", n)
	return nil
}
func (r *repo) ListHostGroups() ([]string, error) {
	var out []string
	for g := range r.groups {
		out = append(out, g)
	}
	return out, nil
}
func (r *repo) DeleteKeys(n string) error           { r.log.add("delete keys %s", n); return nil }
func (r *repo) HasHostGroup(n string) (bool, error) { return r.groups[n], nil }
func (r *repo) AddHostGroup(n string, _ int64) error {
	r.groups[n] = true
	r.log.add("group %s", n)
	return nil
}
func (r *repo) RemoveHostGroup(n string) error { delete(r.groups, n); return nil }
func (r *repo) PutPending(p port.Pending) error {
	r.pending[p.RequestID] = p
	r.log.add("pending")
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
	r.log.add("unpending")
	return nil
}
func (r *repo) Read(_ context.Context, fn func(Repo) error) error  { return fn(r) }
func (r *repo) Write(_ context.Context, fn func(Repo) error) error { return fn(r) }

// planner follows control/app/machine.Planner.Change.
type planner struct {
	store    *repo
	log      *trace
	plans    [][]api.Step
	rollback bool
}

func (p *planner) Change(c *module.Call, f module.Finisher, kind string, data []byte, _ string, _ int64, steps ...api.Step) (api.PlanStatus, error) {
	_ = p.store.PutPending(port.Pending{RequestID: c.RequestID, Kind: kind, Data: data})
	p.plans = append(p.plans, steps)
	if p.rollback {
		p.log.add("rolled back")
		_ = p.store.DeletePending(c.RequestID)
		return api.PlanStatus{State: "rolled_back"}, api.ErrorText(api.CodeCommandFailed, api.Detail("err.detail.command_failed"), "step failed")
	}
	p.log.add("committed")
	return api.PlanStatus{State: "committed"}, f.Finish(c.Ctx, c.RequestID, data)
}

func (p *planner) last() string {
	var out []string
	for _, s := range p.plans[len(p.plans)-1] {
		out = append(out, string(s.Intent)+" "+s.Target)
	}
	return strings.Join(out, "; ")
}

type events struct{ log *trace }

func (e events) Publish(_ context.Context, kind, subject, _ string) {
	e.log.add("event %s %s", kind, subject)
}

type unbind struct{ log *trace }

func (u unbind) HostUserDeleted(_ context.Context, n string) error {
	u.log.add("unbind %s", n)
	return nil
}

// machine is the host agent's passwd and group.
type machine struct{ res api.StateAccountsResult }

func (m *machine) Accounts(context.Context) (api.StateAccountsResult, error) { return m.res, nil }
func (m *machine) Host(context.Context) (api.StateHostResult, error) {
	return api.StateHostResult{OpsUser: "ops", OpsGroup: "ops"}, nil
}

type clock struct{}

func (clock) Now() time.Time { return time.Unix(1_800_000_000, 0) }

func setup(t *testing.T) (*Module, *trace, *planner, *machine, *repo) {
	log := &trace{}
	st := &repo{log: log, users: map[string]port.HostAccount{}, groups: map[string]bool{}, pending: map[string]port.Pending{}}
	pl := &planner{store: st, log: log}
	ma := &machine{res: api.StateAccountsResult{Groups: []api.HostGroupFact{{Name: "sudo", GID: 27, Members: []string{}}}}}
	return &Module{Env: module.Env{Clock: clock{}}, Store: st, Planner: pl, Machine: ma, Events: events{log}, Unbind: unbind{log}}, log, pl, ma, st
}

func call(t *testing.T, m *Module, op api.Op, params any) error {
	t.Helper()
	for _, d := range m.Ops() {
		if d.Op == op {
			_, err := d.Handler(&module.Call{Ctx: context.Background(), RequestID: "r1", Caller: module.Caller{Host: "alice"}, Params: params})
			return err
		}
	}
	t.Fatalf("no op %s", op)
	return nil
}

// A bot is created by one plan (bots group, user, membership); the
// record and the bots group are written only after the plan committed,
// then the event is published.
func TestCreateBotPlanThenRecord(t *testing.T) {
	m, log, pl, _, st := setup(t)
	if err := call(t, m, api.OpHostUserCreate, &api.UserCreateParams{Name: "robo", Kind: "bot"}); err != nil {
		t.Fatal(err)
	}
	if got := pl.last(); got != "host.group.ensure bots; host.user.ensure robo; host.group.member bots" {
		t.Fatalf("plan %s", got)
	}
	want := []string{"pending", "committed", "group bots", "put robo", "unpending", "event host_user.created robo"}
	if !slices.Equal(*log, want) {
		t.Fatalf("order %v, want %v", *log, want)
	}
	if st.users["robo"].Kind != "bot" {
		t.Fatalf("record %+v", st.users["robo"])
	}
}

// A rolled-back plan writes no business data and publishes nothing.
func TestRolledBackWritesNothing(t *testing.T) {
	m, log, pl, _, st := setup(t)
	pl.rollback = true
	if err := call(t, m, api.OpHostUserCreate, &api.UserCreateParams{Name: "carol"}); err == nil {
		t.Fatal("a rolled-back create succeeded")
	}
	if len(st.users) != 0 || len(st.pending) != 0 || slices.ContainsFunc(*log, func(s string) bool { return strings.HasPrefix(s, "event") }) {
		t.Fatalf("users %v pending %v log %v", st.users, st.pending, *log)
	}
}

// Deleting a user is one irreversible step; the sign-in bindings are
// dropped before the record; its key records go in the same transaction,
// then the event follows.
func TestDeleteUnbindsThenForgets(t *testing.T) {
	m, log, pl, ma, st := setup(t)
	st.users["carol"] = port.HostAccount{Name: "carol", Kind: "human"}
	ma.res.Users = []api.HostUserFact{{Name: "carol", UID: 1001, GID: 1001, Shell: "/bin/bash"}}
	if err := call(t, m, api.OpHostUserDelete, &api.NameParams{Name: "carol"}); err != nil {
		t.Fatal(err)
	}
	if got := pl.last(); got != "host.user.remove carol" {
		t.Fatalf("plan %s", got)
	}
	want := []string{"pending", "committed", "unbind carol", "delete carol", "delete keys carol", "unpending", "event host_user.deleted carol"}
	if !slices.Equal(*log, want) {
		t.Fatalf("order %v, want %v", *log, want)
	}
}

// Writes ask the live capability view: sudo still granted blocks delete,
// reserved users are refused, and service accounts cannot be disabled or
// given sudo. Binding a host user does not protect the caller's own account.
func TestRefusals(t *testing.T) {
	m, _, _, ma, st := setup(t)
	st.users["carol"] = port.HostAccount{Name: "carol", Kind: "human"}
	st.users["alice"] = port.HostAccount{Name: "alice", Kind: "human"}
	st.users["svc"] = port.HostAccount{Name: "svc", Kind: "system"}
	ma.res.Users = []api.HostUserFact{{Name: "carol", UID: 1001, GID: 1001, Shell: "/bin/bash"}, {Name: "alice", UID: 1002, GID: 1002, Shell: "/bin/bash"},
		{Name: "svc", UID: 998, GID: 998, Shell: "/usr/sbin/nologin"}, {Name: "root", UID: 0, GID: 0, Shell: "/bin/bash"}}
	ma.res.Groups[0].Members = []string{"carol"}
	for _, c := range []struct {
		op   api.Op
		name string
		code error
	}{
		{api.OpHostUserDelete, "carol", fault.Conflict},
		{api.OpHostUserDisable, "svc", fault.Invalid},
		{api.OpHostUserSudoGrant, "svc", fault.Invalid},
		{api.OpHostUserDelete, "root", fault.Denied},
	} {
		err := call(t, m, c.op, &api.NameParams{Name: c.name})
		if !errors.Is(err, c.code) {
			t.Errorf("%s %s: %v, want %s", c.op, c.name, err, c.code)
		}
	}
}
