// Control plane base dispatch tests tests the control plane's base end to end: the op
// table, the dispatcher and the audit chain on a real CTL database.
package e2e_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/ctlstore"
	"github.com/A1rcreach/air-kit/go/authz/schema"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/dispatch"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	auditdom "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

type fixedClock struct{}

func (fixedClock) Now() time.Time { return time.Unix(1_800_000_000, 0) }

// allowAdminRepo lets alice hold admin and nobody else hold any grant.
type allowAdminRepo struct{}

func (r allowAdminRepo) Read(_ context.Context, fn func(authz.Repo) error) error  { return fn(r) }
func (r allowAdminRepo) Write(_ context.Context, fn func(authz.Repo) error) error { return fn(r) }
func (allowAdminRepo) AuthzRevision() (int64, error)                              { return 1, nil }
func (allowAdminRepo) Account(u string) (port.Account, error)                     { return port.Account{User: u}, nil }
func (allowAdminRepo) GrantsOf(u string) ([]port.AccessGrant, error) {
	if u == "alice" {
		return []port.AccessGrant{{ID: "g-admin", Account: "alice", Source: port.GrantRole, Role: port.RoleAdmin}}, nil
	}
	return nil, nil
}
func (allowAdminRepo) Current([]string) ([]port.RoleVersion, error) { return nil, nil }
func (allowAdminRepo) GroupsOf(string) ([]string, error)            { return nil, nil }
func (allowAdminRepo) AttrsOf(string) (map[string]string, error)    { return nil, nil }

type probeMetas struct{}

func (probeMetas) OpMetas(context.Context) (map[string]schema.ActionMeta, error) {
	return map[string]schema.ActionMeta{
		string(probeRead):  {Mode: schema.ModeAuthorized},
		string(probeWrite): {Mode: schema.ModeAuthorized},
	}, nil
}

// run dispatches one request and returns its (last) response.
func run(d *dispatch.Dispatcher, ctx context.Context, c module.Caller, id string, r api.Request) api.Response {
	var last api.Response
	d.Dispatch(ctx, c, id, r, func(res api.Response) bool { last = res; return true })
	return last
}

type probe struct {
	runs int
	nest func(ctx context.Context) // run by the handler for the name "nest"
}

// The probe borrows two operations of the API table (the dispatcher only
// knows those): a read and a write taking a name.
const (
	probeRead  = api.OpServiceShow
	probeWrite = api.OpServiceDelete
)

func (p *probe) Name() string { return "probe" }
func (p *probe) Ops() []module.OpDef {
	// h answers with result (a value of the operation's result type) or,
	// for the name "wrong", with a value of another type
	h := func(result any) module.Handler {
		return func(c *module.Call) (any, error) {
			p.runs++
			name := c.Params.(*api.NameParams).Name
			if name == "nest" && p.nest != nil {
				p.nest(c.Ctx)
			}
			if name == "missing" {
				return nil, fault.New(fault.NotFound, "no such thing")
			}
			c.ExecSeq = 7
			if name == "wrong" {
				return map[string]string{"ok": name}, nil
			}
			return result, nil
		}
	}
	return []module.OpDef{
		{Op: probeRead, Meta: schema.ActionMeta{Mode: schema.ModeAuthorized}, Effect: module.Read, Resource: module.NoResource, Handler: h(api.ServiceShowResult{})},
		{Op: probeWrite, Meta: schema.ActionMeta{Mode: schema.ModeAuthorized}, Effect: module.Write, Confirm: api.ConfirmStandard, Resource: module.NoResource, Handler: h(api.OpResult{Text: api.Result("result.probe.done")})},
	}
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
	log := &audit.Log{Store: wiring.View(store, wiring.AuditRepo), Clock: fixedClock{}}
	pdp := &authz.Policy{Store: allowAdminRepo{}, Clock: fixedClock{}, Metas: probeMetas{}}
	d := &dispatch.Dispatcher{Ops: ops, PDP: pdp, Audit: log}
	return d, p, log
}

func openDB(t *testing.T) *sqlite.DB { return ctlstore.New(t, "ctlworld") }

func req(op api.Op, params string) api.Request {
	return api.Request{ID: "1", Op: op, Params: []byte(params)}
}

// TestCTLAuditFailureRefuses: the audit cannot be written: every request is refused before anything
// runs, reads included.
func TestCTLAuditFailureRefuses(t *testing.T) {
	t.Parallel()
	d, p, _ := setup(t, brokenStore{})
	for _, op := range []api.Op{probeRead, probeWrite} {
		res := run(d, context.Background(), module.Caller{User: "alice", Via: "cli"}, "r-"+string(op), req(op, `{"name":"x"}`))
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
	t.Parallel()
	d, p, log := setup(t, openDB(t))
	ctx := context.Background()
	cases := []struct {
		id, user string
		r        api.Request
		code     api.Code
	}{
		{"r1", "alice", req(probeWrite, `{"name":"web"}`), ""},
		{"r2", "bob", req(probeWrite, `{"name":"web"}`), api.CodeDenied},
		{"r3", "alice", req(probeWrite, `{"name":"web","role":"admin"}`), api.CodeInvalid},
		{"r4", "alice", req("probe.nope", `{}`), api.CodeInvalid},
		{"r5", "alice", req(probeRead, `{"name":"missing"}`), api.CodeNotFound},
	}
	for _, c := range cases {
		res := run(d, ctx, module.Caller{User: c.user, Via: "cli"}, c.id, c.r)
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
	if rs[0].Decision != "allow" || rs[0].Rule != "role/admin" || rs[1].ExecSeq != 7 || rs[2].Decision != "deny" || rs[4].Decision != "invalid" {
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
			rs[i].Detail = "nothing to see"
		}
	}
	return rs, err
}

func openTamper(t *testing.T, log *audit.Log, seq int64) error {
	t.Helper()
	tampered := &audit.Log{Store: tamperStore{log.Store, seq}, Clock: fixedClock{}}
	_, err := tampered.Verify(context.Background())
	return err
}

// The op table refuses an operation defined twice.
func TestOpsDuplicate(t *testing.T) {
	t.Parallel()
	if _, err := wiring.Ops(&probe{}, &probe{}); err == nil {
		t.Error("an operation defined twice was accepted")
	}
}

// A request is never dispatched inside another: a handler's context
// carries its request, and Dispatch refuses one that does (AIR-INTERNAL)
// before any audit record or handler (two write transactions, nested
// audit records and a wait on itself in one request). Work of its own a
// request queues; a loop dispatches it afterwards.
func TestNestedDispatchRefused(t *testing.T) {
	t.Parallel()
	d, p, log := setup(t, openDB(t))
	var inner *api.Error
	p.nest = func(ctx context.Context) {
		inner = run(d, ctx, module.Caller{User: "alice", Via: "cli"}, "inner", req(probeRead, `{"name":"x"}`)).Error
	}
	res := run(d, context.Background(), module.Caller{User: "alice", Via: "cli"}, "outer", req(probeWrite, `{"name":"nest"}`))
	if !res.OK {
		t.Fatalf("outer request: %+v", res)
	}
	if inner == nil || inner.Code != api.CodeInternal {
		t.Fatalf("nested dispatch: %+v", inner)
	}
	if p.runs != 1 {
		t.Fatalf("handler runs %d, want 1 (only the outer request)", p.runs)
	}
	recs, _, err := log.Query(context.Background(), api.AuditQuery{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.RequestID == "inner" {
			t.Fatalf("the nested request left an audit record: %+v", r)
		}
	}
	if len(recs) != 2 {
		t.Fatalf("audit records %d, want the outer intent and result", len(recs))
	}
}

// A handler answering with another type than its operation's result type
// is refused as AIR-INTERNAL, and audited so.
func TestResultTypeEnforced(t *testing.T) {
	t.Parallel()
	d, _, log := setup(t, openDB(t))
	ctx := context.Background()
	res := run(d, ctx, module.Caller{User: "alice", Via: "cli"}, "w1", req(probeRead, `{"name":"wrong"}`))
	if res.Error == nil || res.Error.Code != api.CodeInternal || res.Result != nil {
		t.Fatalf("a result of the wrong type: %+v", res)
	}
	rs, err := log.List(ctx, 0, 0)
	if err != nil || len(rs) != 2 || rs[1].Code != string(api.CodeInternal) {
		t.Fatalf("audit %+v %v", rs, err)
	}
}
