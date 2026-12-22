package sshkey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/authkeys"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

const (
	keyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a@x"
	keyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEzQ3ZqRa5F0xg0O2SrrUanU1RyPKlkiHdvYA4j5LBIr b@x"
)

type trace []string

func (t *trace) add(f string, a ...any) { *t = append(*t, fmt.Sprintf(f, a...)) }

// repo is ctl.db in memory.
type repo struct {
	log     *trace
	keys    map[string]port.SSHKey
	pending map[string]port.Pending
}

func (r *repo) ListKeys(user string) ([]port.SSHKey, error) {
	var out []port.SSHKey
	for _, k := range r.keys {
		if k.User == user {
			out = append(out, k)
		}
	}
	return out, nil
}
func (r *repo) GetKey(user, fp string) (port.SSHKey, error) {
	if k, ok := r.keys[user+"/"+fp]; ok {
		return k, nil
	}
	return port.SSHKey{}, fault.NotFound
}
func (r *repo) PutKey(k port.SSHKey) error {
	r.keys[k.User+"/"+k.Fingerprint] = k
	r.log.add("put %s %s", k.Name, k.Status)
	return nil
}
func (r *repo) DeleteKeys(string) error { return nil }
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

// planner follows control/app/machine.Planner.Change; a committed plan
// changes the machine's authorized_keys as its steps say.
type planner struct {
	store    *repo
	log      *trace
	ma       *machine
	plans    [][]api.Step
	data     []byte
	rollback bool
}

func (p *planner) Change(c *module.Call, f module.Finisher, kind string, data []byte, _ string, _ int64, steps ...api.Step) (api.PlanStatus, error) {
	_ = p.store.PutPending(port.Pending{RequestID: c.RequestID, Kind: kind, Data: data})
	p.plans, p.data = append(p.plans, steps), data
	if p.rollback {
		_ = p.store.DeletePending(c.RequestID)
		return api.PlanStatus{State: "rolled_back"}, api.ErrorText(api.CodeCommandFailed, api.Detail("err.detail.command_failed"), "step failed")
	}
	for _, s := range steps {
		if s.Expect != p.ma.res.Digest {
			return api.PlanStatus{}, fmt.Errorf("expect %q, have %q", s.Expect, p.ma.res.Digest)
		}
		p.ma.apply(s)
	}
	p.log.add("committed")
	return api.PlanStatus{OpID: "op1", State: "committed"}, f.Finish(c.Ctx, c.RequestID, data)
}

type events struct{ log *trace }

func (e events) Publish(_ context.Context, kind, subject, data string) {
	e.log.add("event %s %s", kind, subject)
}

// machine is bob's authorized_keys and generated keys.
type machine struct{ res api.StateAuthKeysResult }

func (m *machine) Accounts(context.Context) (api.StateAccountsResult, error) {
	return api.StateAccountsResult{Users: []api.HostUserFact{{Name: "bob", UID: 1001, GID: 1001, Home: "/home/bob"},
		{Name: "daemon1", UID: 2, GID: 2, Home: "/"}}}, nil
}
func (m *machine) AuthKeys(_ context.Context, user string) (api.StateAuthKeysResult, error) {
	return m.res, nil
}
func (m *machine) Host(context.Context) (api.StateHostResult, error) {
	return api.StateHostResult{OpsUser: "ops"}, nil
}

func (m *machine) apply(s api.Step) {
	switch s.Intent {
	case api.IntentSSHKeysApply:
		var d api.SSHKeysDelta
		_ = json.Unmarshal(s.Payload, &d)
		for _, l := range d.Add {
			k, _ := authkeys.ParseSingle(l)
			m.res.Entries = append(m.res.Entries, api.AuthKeyEntry{Fingerprint: k.Fingerprint, Type: k.Type, Comment: k.Comment})
		}
		for i := range m.res.Entries {
			e := &m.res.Entries[i]
			e.Disabled = (e.Disabled || slices.Contains(d.Disable, e.Fingerprint)) && !slices.Contains(d.Enable, e.Fingerprint)
		}
		m.res.Entries = slices.DeleteFunc(m.res.Entries, func(e api.AuthKeyEntry) bool { return slices.Contains(d.Remove, e.Fingerprint) })
	case api.IntentSSHKeysGenerate:
		var g api.SSHKeysGenerate
		_ = json.Unmarshal(s.Payload, &g)
		m.res.Generated = append(m.res.Generated, api.GeneratedKey{Path: "/keys/bob/" + g.File, PublicKey: keyB})
		k, _ := authkeys.ParseSingle(keyB)
		m.res.Entries = append(m.res.Entries, api.AuthKeyEntry{Fingerprint: k.Fingerprint, Type: k.Type, Comment: k.Comment})
	}
	m.res.Digest = fmt.Sprint(len(m.res.Entries), m.res.Entries)
}

type clock struct{}

func (clock) Now() time.Time { return time.Unix(1_800_000_000, 0) }

func setup() (*Module, *trace, *planner, *machine, *repo) {
	log := &trace{}
	st := &repo{log: log, keys: map[string]port.SSHKey{}, pending: map[string]port.Pending{}}
	ma := &machine{}
	pl := &planner{store: st, log: log, ma: ma}
	return &Module{Env: module.Env{Clock: clock{}, IDs: &hostfake.IDs{}}, Store: st, Planner: pl, Machine: ma, Events: events{log}}, log, pl, ma, st
}

func call(m *Module, op api.Op, params any) (any, error) {
	for _, d := range m.Ops() {
		if d.Op == op {
			return d.Handler(&module.Call{Ctx: context.Background(), RequestID: "r1", Caller: module.Caller{Host: "bob"}, Params: params})
		}
	}
	return nil, fmt.Errorf("no op %s", op)
}

func fp(line string) string { k, _ := authkeys.ParseSingle(line); return k.Fingerprint }

// add is one ssh.keys.apply step expecting the file as read; the record
// is written only after the plan committed, then the event follows.
func TestAddPlanThenRecord(t *testing.T) {
	m, log, pl, _, st := setup()
	if _, err := call(m, api.OpSSHKeyAdd, &api.SSHKeyAddParams{User: "bob", PublicKey: keyA, Name: "laptop"}); err != nil {
		t.Fatal(err)
	}
	if s := pl.plans[0]; len(s) != 1 || s[0].Intent != api.IntentSSHKeysApply || s[0].Target != "bob" || s[0].Expect != "" {
		t.Fatalf("plan %+v", s)
	}
	want := []string{"pending", "committed", "put laptop active", "unpending", "event sshkey.added bob"}
	if !slices.Equal(*log, want) {
		t.Fatalf("order %v, want %v", *log, want)
	}
	if st.keys["bob/"+fp(keyA)].AddedBy != port.KeyAddedByAirctl {
		t.Fatalf("record %+v", st.keys)
	}
	// Finish repeated (Settle after a crash) applies nothing again
	if err := m.Finish(context.Background(), "r1", pl.data); err != nil || len(*log) != len(want) {
		t.Fatalf("finish again: %v %v", err, *log)
	}
}

// A rolled-back plan writes no record and publishes nothing.
func TestRolledBackWritesNothing(t *testing.T) {
	m, log, pl, _, st := setup()
	pl.rollback = true
	if _, err := call(m, api.OpSSHKeyAdd, &api.SSHKeyAddParams{User: "bob", PublicKey: keyA}); err == nil {
		t.Fatal("a rolled-back add succeeded")
	}
	if len(st.keys) != 0 || len(st.pending) != 0 || slices.ContainsFunc(*log, func(s string) bool { return strings.HasPrefix(s, "event") }) {
		t.Fatalf("keys %v pending %v log %v", st.keys, st.pending, *log)
	}
}

// The business rules stay in the control service: external keys are
// read-only, the last active key is never disabled or revoked, system
// accounts are refused.
func TestKeyRules(t *testing.T) {
	m, _, _, ma, _ := setup()
	if _, err := call(m, api.OpSSHKeyAdd, &api.SSHKeyAddParams{User: "bob", PublicKey: keyA}); err != nil {
		t.Fatal(err)
	}
	ma.res.Entries = append(ma.res.Entries, api.AuthKeyEntry{Fingerprint: fp(keyB)})
	for _, c := range []struct {
		op     api.Op
		params any
		code   error
	}{
		{api.OpSSHKeyDisable, &api.SSHKeyRefParams{User: "bob", Fingerprint: fp(keyB)}, fault.Denied},
		{api.OpSSHKeyAdd, &api.SSHKeyAddParams{User: "daemon1", PublicKey: keyB}, fault.Denied},
		{api.OpSSHKeyAdd, &api.SSHKeyAddParams{User: "bob", PublicKey: keyA}, fault.Conflict},
	} {
		if _, err := call(m, c.op, c.params); !errors.Is(err, c.code) {
			t.Errorf("%s: %v, want %v", c.op, err, c.code)
		}
	}
	ma.res.Entries = ma.res.Entries[:1]
	if _, err := call(m, api.OpSSHKeyRevoke, &api.SSHKeyRefParams{User: "bob", Fingerprint: fp(keyA)}); !errors.Is(err, fault.Conflict) {
		t.Fatalf("revoked the last key: %v", err)
	}
}

// A key already gone from authorized_keys is revoked in the record only:
// no plan is sent.
func TestRevokeGoneKeyRecordOnly(t *testing.T) {
	m, log, pl, ma, st := setup()
	if _, err := call(m, api.OpSSHKeyAdd, &api.SSHKeyAddParams{User: "bob", PublicKey: keyA}); err != nil {
		t.Fatal(err)
	}
	ma.res.Entries = nil
	*log = nil
	if _, err := call(m, api.OpSSHKeyRevoke, &api.SSHKeyRefParams{User: "bob", Fingerprint: fp(keyA)}); err != nil {
		t.Fatal(err)
	}
	if len(pl.plans) != 1 || st.keys["bob/"+fp(keyA)].Status != port.KeyRevoked || !slices.Equal(*log, []string{"put  revoked", "event sshkey.revoked bob"}) {
		t.Fatalf("plans %d record %+v log %v", len(pl.plans), st.keys, *log)
	}
}

// generate's record is completed from the generated public key the
// host agent reports once the plan committed.
func TestGenerateRecordsReportedKey(t *testing.T) {
	m, _, pl, _, st := setup()
	res, err := call(m, api.OpSSHKeyGenerate, &api.SSHKeyGenerateParams{User: "bob", Name: "deploy"})
	if err != nil {
		t.Fatal(err)
	}
	var g api.SSHKeysGenerate
	_ = json.Unmarshal(pl.plans[0][0].Payload, &g)
	if g.Comment != "bob@airctl-deploy" || !strings.HasPrefix(g.File, "deploy-") {
		t.Fatalf("payload %+v", g)
	}
	r := res.(api.SSHKeyGenerateResult)
	if r.Fingerprint != fp(keyB) || r.PrivatePath != "/keys/bob/"+g.File || st.keys["bob/"+fp(keyB)].Name != "deploy" {
		t.Fatalf("result %+v records %+v", r, st.keys)
	}
}

// Two generations in the same second (the test clock never moves) get
// distinct file names: both succeed.
func TestGenerateTwiceInOneSecond(t *testing.T) {
	m, _, pl, _, _ := setup()
	for i := 0; i < 2; i++ {
		if _, err := call(m, api.OpSSHKeyGenerate, &api.SSHKeyGenerateParams{User: "bob", Name: "deploy"}); err != nil {
			t.Fatalf("generation %d: %v", i+1, err)
		}
	}
	var a, b api.SSHKeysGenerate
	_ = json.Unmarshal(pl.plans[0][0].Payload, &a)
	_ = json.Unmarshal(pl.plans[1][0].Payload, &b)
	if a.File == b.File || !strings.HasPrefix(b.File, "deploy-20270115T080000-") {
		t.Fatalf("file names %q %q", a.File, b.File)
	}
}
