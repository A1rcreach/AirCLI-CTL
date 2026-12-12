// Package ctlworld tests the control plane's base end to end: the op
// table, the dispatcher and the audit chain on a real CTL database.
package ctlworld

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	auditdom "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

type clock struct{}

func (clock) Now() time.Time { return time.Unix(1_800_000_000, 0) }

// allowAdmin lets alice do anything and nobody else.
type allowAdmin struct{}

func (allowAdmin) Authorize(_ context.Context, c module.Caller, _ module.OpDef, _ any) (dispatch.Decision, error) {
	if c.User == "alice" {
		return dispatch.Decision{Allow: true, Rule: "builtin:admin"}, nil
	}
	return dispatch.Decision{Rule: "default-deny", Reason: "no role grants it"}, nil
}

type probe struct{ runs int }

type nameParams struct {
	Name string `json:"name"`
}

func (p *probe) Name() string { return "probe" }
func (p *probe) Ops() []module.OpDef {
	h := func(c *module.Call) (any, error) {
		p.runs++
		if c.Params.(*nameParams).Name == "missing" {
			return nil, fault.New(fault.NotFound, "no such thing")
		}
		c.ExecSeq = 7
		return map[string]string{"ok": c.Params.(*nameParams).Name}, nil
	}
	newP := func() any { return &nameParams{} }
	return []module.OpDef{{Op: "probe.read", Effect: module.Read, Params: newP, Handler: h}, {Op: "probe.write", Effect: module.Write, Params: newP, Handler: h}}
}

// brokenStore refuses every transaction (the database is gone or full).
type brokenStore struct{}

func (brokenStore) Read(context.Context, func(port.Tx) error) error {
	return errors.New("disk I/O error")
}
func (brokenStore) Write(context.Context, func(port.Tx) error) error {
	return errors.New("disk I/O error")
}

func setup(t *testing.T, store port.Store) (*dispatch.Dispatcher, *probe, *audit.Log) {
	t.Helper()
	p := &probe{}
	ops, err := wiring.Ops(p)
	if err != nil {
		t.Fatal(err)
	}
	log := &audit.Log{Store: wiring.View(store, wiring.AuditRepo), Clock: clock{}}
	return &dispatch.Dispatcher{Ops: ops, Authz: allowAdmin{}, Audit: log}, p, log
}

func openDB(t *testing.T) *sqlite.DB {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "airctl")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sqlite.Open(filepath.Join(dir, "ctl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func req(op api.Op, params string) api.Request {
	return api.Request{ID: "1", Op: op, Params: []byte(params)}
}

// TestCTLAuditFailureRefuses: the audit cannot be written: every request is refused before anything
// runs, reads included.
func TestCTLAuditFailureRefuses(t *testing.T) {
	d, p, _ := setup(t, brokenStore{})
	for _, op := range []api.Op{"probe.read", "probe.write"} {
		res := d.Dispatch(context.Background(), module.Caller{User: "alice", Via: "cli"}, "r-"+string(op), req(op, `{"name":"x"}`))
		if res.OK || res.Error == nil || res.Error.Code != api.CodeInternal {
			t.Errorf("%s with the audit down: %+v", op, res)
		}
	}
	if p.runs != 0 {
		t.Fatalf("a handler ran %d times without an audit record", p.runs)
	}
}

// Every request — allowed, denied, invalid, failing — is exactly one
// intent and one result under its request id, and the chain verifies.
func TestEveryRequestAuditedTwice(t *testing.T) {
	d, p, log := setup(t, openDB(t))
	ctx := context.Background()
	cases := []struct {
		id, user string
		r        api.Request
		code     api.Code
	}{
		{"r1", "alice", req("probe.write", `{"name":"web"}`), ""},
		{"r2", "bob", req("probe.write", `{"name":"web"}`), api.CodeDenied},
		{"r3", "alice", req("probe.write", `{"name":"web","role":"admin"}`), api.CodeInvalid},
		{"r4", "alice", req("probe.nope", `{}`), api.CodeInvalid},
		{"r5", "alice", req("probe.read", `{"name":"missing"}`), api.CodeNotFound},
	}
	for _, c := range cases {
		res := d.Dispatch(ctx, module.Caller{User: c.user, Via: "web"}, c.id, c.r)
		if c.code == "" && !res.OK || c.code != "" && (res.Error == nil || res.Error.Code != c.code) || res.RequestID != c.id {
			t.Errorf("%s: %+v", c.id, res)
		}
	}
	if p.runs != 2 {
		t.Errorf("handlers ran %d times, want 2 (the allowed ones)", p.runs)
	}
	rs, err := log.List(ctx, 0, 0)
	if err != nil || len(rs) != 2*len(cases) {
		t.Fatalf("%d records %v", len(rs), err)
	}
	for i, c := range cases {
		in, out := rs[2*i], rs[2*i+1]
		if in.Phase != "intent" || out.Phase != "result" || in.RequestID != c.id || out.RequestID != c.id || in.Request != out.Request {
			t.Errorf("%s: records %+v / %+v", c.id, in, out)
		}
		if (out.Outcome == "ok") != (c.code == "") || out.Code != string(c.code) {
			t.Errorf("%s: result %+v", c.id, out)
		}
	}
	if rs[0].Decision != "allow" || rs[0].Rule != "builtin:admin" || rs[1].ExecSeq != 7 || rs[2].Decision != "deny" || rs[4].Decision != "invalid" {
		t.Errorf("decisions %+v", rs[:5])
	}
	if _, err := log.Verify(ctx); err != nil {
		t.Fatal(err)
	}
	// tampering breaks the chain
	if err := openTamper(t, log, rs[3].Seq); err == nil {
		t.Error("a changed record still verifies")
	}
}

// tamperStore reads the chain with one record's reason changed, as if
// someone had edited the database file.
type tamperStore struct {
	port.UnitOfWork[port.AuditRepo]
	seq int64
}

type tamperTx struct {
	port.AuditRepo
	seq int64
}

func (s tamperStore) Read(ctx context.Context, fn func(port.AuditRepo) error) error {
	return s.UnitOfWork.Read(ctx, func(tx port.AuditRepo) error { return fn(tamperTx{tx, s.seq}) })
}

func (t tamperTx) ListAudit(after int64, limit int) ([]auditdom.Record, error) {
	rs, err := t.AuditRepo.ListAudit(after, limit)
	for i := range rs {
		if rs[i].Seq == t.seq {
			rs[i].Reason = "nothing to see"
		}
	}
	return rs, err
}

func openTamper(t *testing.T, log *audit.Log, seq int64) error {
	t.Helper()
	tampered := &audit.Log{Store: tamperStore{log.Store, seq}, Clock: clock{}}
	_, err := tampered.Verify(context.Background())
	return err
}

// The op table refuses an operation defined twice.
func TestOpsDuplicate(t *testing.T) {
	if _, err := wiring.Ops(&probe{}, &probe{}); err == nil {
		t.Error("an operation defined twice was accepted")
	}
}
