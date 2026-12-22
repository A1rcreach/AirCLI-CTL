package dispatch

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/teststore"
)

type fixture struct {
	d     *Dispatcher
	store port.Store
	calls int
	fail  bool
}

// ctlUID is the control service's host uid in these tests.
const ctlUID = 900

// store adapts the test store to the narrow views the dispatcher holds.
type store struct {
	s    port.Store
	fail *bool
}

func (s store) Record(ctx context.Context, es ...audit.Entry) (int64, error) {
	if s.fail != nil && *s.fail {
		return 0, errors.New("disk full")
	}
	var seq int64
	err := s.s.Write(ctx, func(tx port.Tx) error {
		for _, e := range es {
			got, err := tx.AppendAudit(e)
			if err != nil {
				return err
			}
			seq = got.Seq
		}
		return nil
	})
	return seq, err
}

func setup(t *testing.T, uid uint32) *fixture {
	t.Helper()
	f := &fixture{store: teststore.New(t)}
	st := store{f.store, &f.fail}
	f.d = &Dispatcher{Audit: st, Resolver: Peers{CTLUID: ctlUID, CTLUser: "airctl-ctl"}, Clock: &hostfake.Clock{}, IDs: &hostfake.IDs{},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	auth, r := access.OpMeta{Mode: access.ModeAuthorized}, module.Read
	f.d.defs = map[api.Op]module.OpDef{
		api.OpIdentityWhoami: {Op: api.OpIdentityWhoami, Meta: auth, Effect: r, Resource: module.NoResource, Handler: func(c *module.Call) (any, error) {
			f.calls++
			return api.WhoamiResult{UID: c.Subject.UID, Account: c.Subject.User}, nil
		}},
		api.OpSystemEvents: {Op: api.OpSystemEvents, Meta: auth, Effect: r, Resource: module.NoResource, Handler: func(c *module.Call) (any, error) {
			for i := 1; i <= 3; i++ {
				if err := c.Emit([]api.Event{{Seq: int64(i)}}); err != nil {
					return nil, err
				}
			}
			return []api.Event{}, nil
		}},
		api.OpAuditExecVerify: {Op: api.OpAuditExecVerify, Meta: auth, Effect: r, Resource: module.SystemResource, Handler: func(*module.Call) (any, error) {
			f.calls++
			return api.AuditVerifyResult{}, nil
		}},
		api.OpSystemHealth: {Op: api.OpSystemHealth, Meta: auth, Effect: r, Resource: module.NoResource, Handler: func(*module.Call) (any, error) { panic("boom") }},
		api.OpSystemStatus: {Op: api.OpSystemStatus, Meta: auth, Effect: r, Handler: func(*module.Call) (any, error) { return nil, nil },
			Resource: func(context.Context, access.Subject, any) (access.Resource, error) { panic("loader boom") }},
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
		es, err = tx.QueryAudit(port.AuditFilter{Limit: 1})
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

// The host agent knows two callers: local root and the control service's link;
// any other uid is refused when it connects. Without an acting account
// both act under their built-in rule.
func TestBuiltinCallers(t *testing.T) {
	f := setup(t, 1000)
	if _, err := f.d.Open(context.Background(), access.Peer{UID: 1000, GID: 1000, PID: 42}); api.AsError(err).Code != api.CodeDenied {
		t.Fatalf("uid 1000 connected: %v", err)
	}
	for uid, rule := range map[uint32]string{0: "builtin/local-root", ctlUID: "builtin/control-service"} {
		s := session(t, f, uid)
		if r := f.call(t, s, map[string]any{"id": "1", "op": "audit.exec.verify", "params": map[string]any{}}); !r[0].OK {
			t.Fatalf("uid %d: %+v", uid, r)
		}
		if a := f.lastAudit(t); a.Rule != rule || a.Decision != "allow" {
			t.Fatalf("uid %d audit %+v", uid, a)
		}
	}
	// a session token is not a daemon credential
	if r := f.call(t, session(t, f, ctlUID), map[string]any{"id": "2", "op": "audit.exec.verify", "params": map[string]any{}, "token": "t"}); r[0].Error == nil || r[0].Error.Code != api.CodeInvalid {
		t.Fatalf("token: %+v", r)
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

// T-12: no exec_log intent, no request. With the log unwritable a read and
// a write are both refused and neither handler runs; a request that runs
// leaves exactly an intent and then a result under one request id.
func TestExecLogFailureRefusesAll(t *testing.T) {
	f := setup(t, 0)
	f.d.defs[api.OpServiceMonitorScan] = module.OpDef{Op: api.OpServiceMonitorScan, Meta: access.OpMeta{Mode: access.ModeAuthorized}, Effect: module.Local, Resource: module.NoResource,
		Handler: func(*module.Call) (any, error) { f.calls++; return api.OpResult{}, nil }}
	s := session(t, f, 0)
	f.fail = true
	for _, op := range []api.Op{api.OpIdentityWhoami, api.OpServiceMonitorScan} {
		rs := f.call(t, s, map[string]any{"id": "1", "op": op, "params": map[string]any{}})
		if len(rs) != 1 || rs[0].Error == nil || rs[0].Error.Code != api.CodeInternal {
			t.Fatalf("%s with the exec_log unwritable: %+v", op, rs)
		}
	}
	if f.calls != 0 {
		t.Fatalf("%d handlers ran without an intent record", f.calls)
	}
	f.fail = false
	f.call(t, s, map[string]any{"id": "2", "op": api.OpIdentityWhoami, "params": map[string]any{}})
	var es []audit.Entry
	_ = f.store.Read(context.Background(), func(tx port.Tx) error { var err error; es, err = tx.AllAudit(); return err })
	n := len(es)
	if n < 2 || es[n-2].Phase != audit.Intent || es[n-1].Phase != audit.Result || es[n-2].RequestID != es[n-1].RequestID || es[n-1].Outcome != "ok" {
		t.Fatalf("records %+v", es)
	}
	var open []audit.Entry
	_ = f.store.Read(context.Background(), func(tx port.Tx) error { var err error; open, err = tx.OpenIntents(); return err })
	if len(open) != 0 {
		t.Fatalf("open intents %+v", open)
	}
}

func TestEarlyRefusalProjectsSafeFields(t *testing.T) {
	raw := []byte(`{"account":"alice","password":"hunter2"}`)
	frame := append([]byte(nil), raw...)
	params := auditParams(api.OpIdentityLogin, raw)
	audited, err := requestDocument(api.OpIdentityLogin, raw, params, frame)
	if err != nil {
		t.Fatal(err)
	}
	text := string(audited)
	if strings.Contains(text, "hunter2") {
		t.Fatalf("password leaked: %s", text)
	}
	if !strings.Contains(text, "alice") {
		t.Fatalf("safe account missing: %s", text)
	}
}
