package dispatch

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/fakes"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

type counting struct {
	inner authz.Evaluator
	n     *int
}

func (c counting) Evaluate(ctx context.Context, r access.Request) access.Decision {
	*c.n++
	return c.inner.Evaluate(ctx, r)
}

func (c counting) Explain(ctx context.Context, r access.Request) (access.Decision, []string) {
	return c.inner.Explain(ctx, r)
}

type fixture struct {
	d     *Dispatcher
	store port.Store
	evals int
	calls int
}

type resolver struct{}

func (resolver) Resolve(_ context.Context, p access.Peer) (access.Subject, error) {
	user := "tester"
	if p.UID == delegateUID {
		user = "ctl-service"
	}
	s := access.Subject{UID: p.UID, PID: p.PID, User: user, Role: access.RoleMember}
	if p.UID == 0 {
		s.User, s.Role = "root", access.RoleAdmin
	}
	return s, nil
}

const delegateUID = 900

func (resolver) IsDelegate(s access.Subject) bool { return s.User == "ctl-service" }

func (r resolver) Represent(_ context.Context, d access.Subject, as, via string) (access.Subject, error) {
	if !r.IsDelegate(d) {
		return d, fault.New(fault.Denied, "only the delegate account may act for another user")
	}
	return access.Subject{UID: 1000, User: as, Delegate: d.User, Via: via}, nil
}

func (resolver) Lookup(context.Context, string) (access.Subject, error) { return access.Subject{}, nil }

// store adapts the test store to the narrow views the dispatcher holds.
type store struct{ s port.Store }

func (s store) Read(ctx context.Context, fn func(port.PolicyRepo) error) error {
	return s.s.Read(ctx, func(tx port.Tx) error { return fn(tx) })
}

func (s store) Record(ctx context.Context, e audit.Entry) error {
	return s.s.Write(ctx, func(tx port.Tx) error { _, err := tx.AppendAudit(e); return err })
}

func setup(t *testing.T, uid uint32) *fixture {
	t.Helper()
	f := &fixture{store: teststore.New(t)}
	st := store{f.store}
	f.d = &Dispatcher{Policy: st, Audit: st, Resolver: resolver{}, Clock: &fakes.Clock{}, IDs: &fakes.IDs{}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Evaluator: func(r port.PolicyRepo) authz.Evaluator { return counting{authz.New(r), &f.evals} },
	}
	pub, r := access.PublicRead, module.Read
	f.d.defs = map[api.Op]module.OpDef{
		api.OpIdentityWhoami: {Op: api.OpIdentityWhoami, Class: pub, Effect: r, Resource: module.NoResource, Handler: func(c *module.Call) (any, error) {
			f.calls++
			return api.WhoamiResult{UID: c.Subject.UID, User: c.Subject.User}, nil
		}},
		api.OpSystemEvents: {Op: api.OpSystemEvents, Class: pub, Effect: r, Resource: module.NoResource, Handler: func(c *module.Call) (any, error) {
			for i := 1; i <= 3; i++ {
				if err := c.Emit([]api.Event{{Seq: int64(i)}}); err != nil {
					return nil, err
				}
			}
			return []api.Event{}, nil
		}},
		api.OpAuditVerify: {Op: api.OpAuditVerify, Class: access.AdminOnly, Effect: r, Resource: module.SystemResource, Handler: func(*module.Call) (any, error) {
			f.calls++
			return nil, nil
		}},
		api.OpSystemHealth: {Op: api.OpSystemHealth, Class: pub, Effect: r, Resource: module.NoResource, Handler: func(*module.Call) (any, error) { panic("boom") }},
		api.OpSystemStatus: {Op: api.OpSystemStatus, Class: pub, Effect: r, Handler: func(*module.Call) (any, error) { return nil, nil },
			Resource: func(context.Context, access.Subject, any) (access.Resource, error) { panic("loader boom") }},
		api.OpReconcileCorrect: {Op: api.OpReconcileCorrect, Class: access.InternalOnly, Effect: module.Journaled, Resource: module.NoResource, Handler: func(*module.Call) (any, error) {
			f.calls++
			return nil, nil
		}},
	}
	return f
}

func (f *fixture) call(t *testing.T, s *Session, req map[string]any) []api.Response {
	t.Helper()
	raw, _ := json.Marshal(req)
	var out []api.Response
	f.d.Handle(context.Background(), s, raw, func(r api.Response) bool { out = append(out, r); return true })
	return out
}

func (f *fixture) lastAudit(t *testing.T) audit.Entry {
	t.Helper()
	var es []audit.Entry
	if err := f.store.Read(context.Background(), func(tx port.Tx) error {
		var err error
		es, err = tx.ListAudit(1)
		return err
	}); err != nil || len(es) == 0 {
		t.Fatalf("no audit: %v", err)
	}
	return es[0]
}

func session(t *testing.T, f *fixture, uid uint32) *Session {
	s, err := f.d.Open(context.Background(), access.Peer{UID: uid, GID: uid, PID: 42})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Policy is evaluated exactly once per request, allowed or denied.
func TestEvaluateOncePerRequest(t *testing.T) {
	f := setup(t, 1000)
	s := session(t, f, 1000)
	if r := f.call(t, s, map[string]any{"id": "1", "op": "identity.whoami", "params": map[string]any{}}); !r[0].OK {
		t.Fatalf("%+v", r)
	}
	if f.evals != 1 || f.calls != 1 {
		t.Fatalf("evals=%d calls=%d", f.evals, f.calls)
	}
	r := f.call(t, s, map[string]any{"id": "2", "op": "audit.verify", "params": map[string]any{}})
	if r[0].OK || r[0].Error.Code != api.CodeDenied || f.evals != 2 || f.calls != 1 {
		t.Fatalf("deny: %+v evals=%d calls=%d", r, f.evals, f.calls)
	}
	if a := f.lastAudit(t); a.Decision != "deny" || a.Rule != "default-deny" || a.Op != "audit.verify" {
		t.Fatalf("audit %+v", a)
	}
	// root is admin by rule, decided once
	root := session(t, f, 0)
	if r := f.call(t, root, map[string]any{"id": "3", "op": "audit.verify", "params": map[string]any{}}); !r[0].OK || f.evals != 3 {
		t.Fatalf("root: %+v evals=%d", r, f.evals)
	}
	if a := f.lastAudit(t); a.Rule != "builtin:admin" || a.Decision != "allow" {
		t.Fatalf("audit %+v", a)
	}
}

// Unknown params and envelope fields are rejected and audited as invalid.
func TestStrictDecoding(t *testing.T) {
	f := setup(t, 1000)
	s := session(t, f, 0)
	r := f.call(t, s, map[string]any{"id": "1", "op": "identity.whoami", "params": map[string]any{"uid": 0, "confirm_root": true}})
	if r[0].OK || r[0].Error.Code != api.CodeInvalid || f.calls != 0 {
		t.Fatalf("%+v", r)
	}
	if a := f.lastAudit(t); a.Decision != "invalid" {
		t.Fatalf("audit %+v", a)
	}
	raw, _ := json.Marshal(map[string]any{"id": "2", "op": "identity.whoami", "params": map[string]any{}, "user": "root"})
	if f.d.Handle(context.Background(), s, raw, func(api.Response) bool { return true }) {
		t.Fatal("bad envelope must close the connection")
	}
	r = f.call(t, s, map[string]any{"id": "3", "op": "system.shell", "params": map[string]any{}})
	if r[0].Error == nil || r[0].Error.Code != api.CodeInvalid {
		t.Fatalf("unknown op: %+v", r)
	}
	r = f.call(t, s, map[string]any{"v": 1, "id": "4", "op": "identity.whoami", "params": map[string]any{}})
	if r[0].Error == nil || r[0].Error.Code != api.CodeInvalid {
		t.Fatalf("a protocol version field must be rejected: %+v", r)
	}
}

// Internal operations are refused to every client, root included, and
// run for internal subjects through the same policy and audit path.
func TestInternalOnly(t *testing.T) {
	f := setup(t, 0)
	root := session(t, f, 0)
	r := f.call(t, root, map[string]any{"id": "1", "op": "reconcile.correct", "params": map[string]any{"name": "x", "actions": []string{"start"}}})
	if r[0].Error == nil || r[0].Error.Code != api.CodeDenied || f.calls != 0 {
		t.Fatalf("client reconcile.correct: %+v", r)
	}
	// no plain-service facts: even the internal subject is refused
	_, err := f.d.Internal(context.Background(), access.Internal("reconciler"), api.OpReconcileCorrect, &api.ReconcileCorrectParams{Name: "x"})
	if api.AsError(err).Code != api.CodeDenied || f.calls != 0 {
		t.Fatalf("internal without facts: %v", err)
	}
	if a := f.lastAudit(t); a.User != "internal:reconciler" || a.Decision != "deny" {
		t.Fatalf("audit %+v", a)
	}
	if _, err := f.d.Internal(context.Background(), access.Subject{UID: 0}, api.OpReconcileCorrect, &api.ReconcileCorrectParams{}); err == nil {
		t.Fatal("Internal accepted a non-internal subject")
	}
}

func TestStreamAndPanicIsolation(t *testing.T) {
	f := setup(t, 0)
	s := session(t, f, 0)
	r := f.call(t, s, map[string]any{"id": "1", "op": "system.events", "params": map[string]any{"follow": true}})
	if len(r) != 4 || !r[0].More || r[3].More || r[0].ID != "1" {
		t.Fatalf("stream %+v", r)
	}
	r = f.call(t, s, map[string]any{"id": "2", "op": "system.health", "params": map[string]any{}})
	if r[0].Error == nil || r[0].Error.Code != api.CodeInternal {
		t.Fatalf("panic: %+v", r)
	}
	if r[0].RequestID == "" {
		t.Fatalf("no request id: %+v", r[0])
	}
	r = f.call(t, s, map[string]any{"id": "2b", "op": "system.status", "params": map[string]any{}})
	if r[0].Error == nil || r[0].Error.Code != api.CodeInternal {
		t.Fatalf("loader panic: %+v", r)
	}
	if r = f.call(t, s, map[string]any{"id": "3", "op": "identity.whoami", "params": map[string]any{}}); !r[0].OK {
		t.Fatalf("after panic: %+v", r)
	}
}
