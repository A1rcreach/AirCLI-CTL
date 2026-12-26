package dispatch

import (
	"context"
	"encoding/json"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/hostfake"
)

func eqStrCond(ref, val string) dpol.Cond {
	return dpol.Cond{Eq: &dpol.Cmp{Left: dpol.Expr{Ref: ref}, Right: dpol.Expr{Str: &val}}}
}

type panicPDP struct{}

func (panicPDP) Revision(context.Context) (int64, error) { panic("Authorize") }
func (panicPDP) Snapshot(context.Context, module.Caller) authz.Snapshot {
	panic("Authorize")
}
func (panicPDP) StillValid(context.Context, authz.Snapshot, authz.DecideRequest) (authz.Snapshot, module.Decision, bool, error) {
	panic("Authorize")
}

type recNode struct {
	local   string
	desc    api.NodeDescribed
	descErr error
	fwd     api.Request
	fwdN    int
}

func (n *recNode) IsLocal(nodeID string) bool { return nodeID == "" || nodeID == n.local }
func (n *recNode) LocalID() string            { return n.local }
func (n *recNode) Describe(context.Context, string, api.NodeDescribeParams) (api.NodeDescribed, error) {
	return n.desc, n.descErr
}
func (n *recNode) ForwardOp(_ context.Context, _ string, req api.Request, send func(api.Response) bool) api.Response {
	n.fwd, n.fwdN = req, n.fwdN+1
	raw, _ := json.Marshal(api.UserInfo{Name: "alice", Kind: "human", Groups: []string{}})
	resp := api.Response{ID: req.ID, OK: true, Result: raw}
	send(resp)
	return resp
}
func (n *recNode) OpenSession(context.Context, string, api.Request) (net.Conn, error) {
	return nil, nil
}
func (n *recNode) DropPlan(context.Context, string, string) error { return nil }

func showOp(rev *int64, loads *int, ran *string, stamped *int64) module.OpDef {
	return module.OpDef{
		Op: api.OpHostUserShow, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Read,
		Resource: func(_ context.Context, _ module.Caller, params any) (module.Resource, error) {
			if loads != nil {
				*loads++
			}
			r := module.NamedResource(module.HostUser, params.(*api.NameParams).Name)
			if rev != nil {
				r.Revision = *rev
			}
			return r, nil
		},
		Handler: func(c *module.Call) (any, error) {
			if ran != nil {
				*ran = c.Caller.User
			}
			if stamped != nil {
				*stamped = c.Grant.Resource.Revision
			}
			return api.UserInfo{Name: c.Params.(*api.NameParams).Name, Kind: "human", Groups: []string{}}, nil
		},
		Fields: []string{"name", "kind", "groups"},
	}
}

func allowShow() port.AccessGrant {
	return port.AccessGrant{
		ID: "g-show", Account: "alice", Source: port.GrantDirect,
		Rules: []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{string(api.OpHostUserShow)}, Fields: dpol.AllFields()}},
	}
}

func TestClientActingRefused(t *testing.T) {
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{api.OpHostUserShow: showOp(nil, nil, nil, nil)},
		PDP: newTestPDP(hostfake.NewClock(time.Unix(100, 0)), allowShow()), Audit: &memAudit{}, Contract: "fp",
	}
	res, records := run(d, module.Caller{User: "alice", Via: "cli"}, api.Request{
		ID: "1", Op: api.OpHostUserShow, Params: []byte(`{"name":"alice"}`),
		Acting: &api.Acting{Account: "alice", Control: &api.Control{Allow: true}},
	})
	if res.OK || res.Error == nil || res.Error.Code != api.CodeDenied {
		t.Fatalf("client Acting: %+v", res)
	}
	if len(records) < 2 || records[0].Decision != "deny" {
		t.Fatalf("audit %+v", records)
	}
}

func TestDescribeLocalFactsOnly(t *testing.T) {
	rev := int64(9)
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{api.OpHostUserShow: showOp(&rev, nil, nil, nil)},
		PDP: panicPDP{}, Audit: &memAudit{},
	}
	got, err := d.DescribeLocal(context.Background(), api.NodeDescribeParams{Op: api.OpHostUserShow, Params: json.RawMessage(`{"name":"alice"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "alice" || got.Revision != 9 || got.Kind != module.HostUser {
		t.Fatalf("described %+v", got)
	}
}

func TestDecideSharedByAsk(t *testing.T) {
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{api.OpHostUserShow: showOp(nil, nil, nil, nil)},
		PDP: newTestPDP(hostfake.NewClock(time.Unix(100, 0)), allowShow()), Audit: &memAudit{},
	}
	caller := module.Caller{User: "alice", Via: "cli"}
	params := &api.NameParams{Name: "alice"}
	raw := json.RawMessage(`{"name":"alice"}`)
	got, err := d.Decide(context.Background(), caller, "", string(api.OpHostUserShow), params, raw)
	if err != nil {
		t.Fatal(err)
	}
	ex, err := d.Explain(context.Background(), caller, "", string(api.OpHostUserShow), params, raw)
	if err != nil {
		t.Fatal(err)
	}
	if ex.Decision.Allow != got.Decision.Allow || ex.Decision.Rule != got.Decision.Rule || ex.Resource.ID != got.Resource.ID {
		t.Fatalf("Explain %+v vs Decide %+v", ex.Decision, got.Decision)
	}
}

func TestLocalAndRemoteSameVerdict(t *testing.T) {
	rev := int64(4)
	local := &Dispatcher{
		Ops: map[api.Op]module.OpDef{api.OpHostUserShow: showOp(&rev, nil, nil, nil)},
		PDP: newTestPDP(hostfake.NewClock(time.Unix(100, 0)), allowShow()), Audit: &memAudit{},
	}
	node := &recNode{local: "hub", desc: api.NodeDescribed{
		Kind: module.HostUser, Name: "alice", Revision: 4,
	}}
	remote := &Dispatcher{
		Ops: local.Ops, PDP: local.PDP, Audit: &memAudit{}, Node: node,
	}
	caller := module.Caller{User: "alice", Via: "cli"}
	params := &api.NameParams{Name: "alice"}
	raw := json.RawMessage(`{"name":"alice"}`)
	a, err := local.Decide(context.Background(), caller, "", string(api.OpHostUserShow), params, raw)
	if err != nil {
		t.Fatal(err)
	}
	b, err := remote.Decide(context.Background(), caller, "spoke-1", string(api.OpHostUserShow), params, raw)
	if err != nil {
		t.Fatal(err)
	}
	if a.Decision.Allow != b.Decision.Allow || a.Decision.Rule != b.Decision.Rule || a.Resource.ID != b.Resource.ID {
		t.Fatalf("local %+v remote %+v", a.Decision, b.Decision)
	}
}

func TestHubLocalStampsDescribeRevision(t *testing.T) {
	loads := 0
	var stamped int64
	rev := int64(7)
	op := showOp(&rev, &loads, nil, &stamped)
	load := op.Resource
	op.Resource = func(ctx context.Context, caller module.Caller, params any) (module.Resource, error) {
		r, err := load(ctx, caller, params)
		rev++
		return r, err
	}
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{api.OpHostUserShow: op},
		PDP: newTestPDP(hostfake.NewClock(time.Unix(100, 0)), allowShow()), Audit: &memAudit{}, Contract: "fp",
	}
	res, _ := run(d, module.Caller{User: "alice", Via: "cli"}, api.Request{ID: "1", Op: api.OpHostUserShow, Params: []byte(`{"name":"alice"}`)})
	if !res.OK {
		t.Fatalf("%+v", res)
	}
	if stamped != 7 {
		t.Fatalf("stamped revision %d, want describe-time 7 (loads %d)", stamped, loads)
	}
}

func TestSpokeExecuteDoesNotAuthorize(t *testing.T) {
	var ran string
	var stamped int64
	rev := int64(3)
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{api.OpHostUserShow: showOp(&rev, nil, &ran, &stamped)},
		PDP: panicPDP{}, Audit: &memAudit{},
	}
	var last api.Response
	d.Execute(context.Background(), "req-x", api.Request{
		ID: "1", Op: api.OpHostUserShow, Params: []byte(`{"name":"alice"}`),
		Acting: &api.Acting{Account: "bob", Control: &api.Control{Allow: true, ResourceRevision: 11, Scope: api.SomeFields("name", "kind", "groups")}},
	}, func(r api.Response) bool { last = r; return true })
	if !last.OK {
		t.Fatalf("execute %+v", last)
	}
	if ran != "bob" {
		t.Fatalf("executing account %q", ran)
	}
	if stamped != 11 {
		t.Fatalf("spoke stamped %d, want 11", stamped)
	}
}

func TestHubAuditAndSpokeActing(t *testing.T) {
	rev := int64(5)
	node := &recNode{local: "hub", desc: api.NodeDescribed{
		Kind: module.HostUser, Name: "alice", Revision: 5,
	}}
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{api.OpHostUserShow: showOp(&rev, nil, nil, nil)},
		PDP: newTestPDP(hostfake.NewClock(time.Unix(100, 0)), allowShow()), Audit: &memAudit{}, Contract: "fp", Node: node,
	}
	res, records := run(d, module.Caller{User: "alice", Via: "cli"}, api.Request{
		ID: "1", Op: api.OpHostUserShow, Params: []byte(`{"name":"alice"}`), NodeID: "spoke-1",
	})
	if !res.OK {
		t.Fatalf("%+v", res)
	}
	var intent, result *audit.Record
	for i := range records {
		switch records[i].Phase {
		case audit.Intent:
			intent = &records[i]
		case audit.Result:
			result = &records[i]
		}
	}
	if intent == nil || intent.Decision != "allow" || intent.Account != "alice" {
		t.Fatalf("hub intent %+v", intent)
	}
	if result == nil || result.Outcome != "ok" {
		t.Fatalf("hub result %+v", result)
	}
	if node.fwdN != 1 || node.fwd.Acting == nil || node.fwd.Acting.Control == nil || !node.fwd.Acting.Control.Allow {
		t.Fatalf("spoke acting %+v", node.fwd)
	}
	if node.fwd.Acting.Account != "alice" || node.fwd.Acting.Control.ResourceRevision != 5 {
		t.Fatalf("acting %+v", node.fwd.Acting)
	}
}

func TestNodeOfflineWritesHubFailure(t *testing.T) {
	node := &recNode{local: "hub", descErr: api.ErrorText(api.CodeUnavailable, api.Detail("err.detail.node.offline", "node", "spoke-1"), "node spoke-1 is offline")}
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{api.OpHostUserShow: showOp(nil, nil, nil, nil)},
		PDP: newTestPDP(hostfake.NewClock(time.Unix(100, 0)), allowShow()), Audit: &memAudit{}, Contract: "fp", Node: node,
	}
	res, records := run(d, module.Caller{User: "alice", Via: "cli"}, api.Request{
		ID: "1", Op: api.OpHostUserShow, Params: []byte(`{"name":"alice"}`), NodeID: "spoke-1",
	})
	if res.OK || res.Error == nil || res.Error.Code != api.CodeUnavailable {
		t.Fatalf("%+v", res)
	}
	var result *audit.Record
	for i := range records {
		if records[i].Phase == audit.Result {
			result = &records[i]
		}
	}
	if result == nil || result.Outcome != "error" {
		t.Fatalf("hub failure result %+v records %+v", result, records)
	}
}

func TestAccessCheckNodeIDUsesRemoteFacts(t *testing.T) {
	node := &recNode{local: "hub", desc: api.NodeDescribed{
		Kind: module.HostUser, Name: "alice", Revision: 2,
	}}
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{api.OpHostUserShow: showOp(nil, nil, nil, nil)},
		PDP: newTestPDP(hostfake.NewClock(time.Unix(100, 0)), allowShow()), Node: node,
	}
	ex, err := d.Explain(context.Background(), module.Caller{User: "alice", Via: "cli"}, "spoke-1", string(api.OpHostUserShow), &api.NameParams{Name: "alice"}, json.RawMessage(`{"name":"alice"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !ex.Decision.Allow || ex.Resource.ID != "alice" || ex.Resource.Revision != 2 {
		t.Fatalf("check on spoke facts %+v %+v", ex.Decision, ex.Resource)
	}
}

type scriptedNode struct {
	local   string
	desc    api.NodeDescribed
	descN   int
	fwds    []api.Request
	dropped []string
	onFwd   func(req api.Request) api.Response
}

func (n *scriptedNode) IsLocal(nodeID string) bool { return nodeID == "" || nodeID == n.local }
func (n *scriptedNode) LocalID() string            { return n.local }
func (n *scriptedNode) Describe(context.Context, string, api.NodeDescribeParams) (api.NodeDescribed, error) {
	n.descN++
	return n.desc, nil
}
func (n *scriptedNode) ForwardOp(_ context.Context, _ string, req api.Request, send func(api.Response) bool) api.Response {
	n.fwds = append(n.fwds, req)
	var resp api.Response
	if n.onFwd != nil {
		resp = n.onFwd(req)
	} else {
		resp = api.Response{ID: req.ID, OK: true, Result: json.RawMessage(`{}`)}
	}
	send(resp)
	return resp
}
func (n *scriptedNode) OpenSession(context.Context, string, api.Request) (net.Conn, error) {
	return nil, nil
}
func (n *scriptedNode) DropPlan(_ context.Context, _ string, id string) error {
	n.dropped = append(n.dropped, id)
	return nil
}

func testPlanOpDef(handler module.Handler) module.OpDef {
	return module.OpDef{
		Op: api.OpReconcilePlan, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Read,
		Resource: func(context.Context, module.Caller, any) (module.Resource, error) {
			r := module.KindResource(module.Service)
			r.SetStates()
			return r, nil
		},
		Handler: handler,
		ListFilter: module.FieldItems(
			api.OpServiceShow, module.Service,
			func(r api.PlanResult) []api.ServicePlan { return r.Services },
			func(r api.PlanResult, kept []api.ServicePlan) api.PlanResult {
				if len(kept) < len(r.Services) {
					r.Digest, r.ID, r.ExpiresAt = "", "", 0
				}
				r.Services = kept
				return r
			},
			func(s api.ServicePlan) string { return s.Name },
		),
	}
}

func testStatusOpDef() module.OpDef {
	return module.OpDef{
		Op: api.OpReconcileStatus, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Read,
		Resource: func(context.Context, module.Caller, any) (module.Resource, error) {
			r := module.KindResource(module.Service)
			r.SetStates()
			return r, nil
		},
		Handler: func(*module.Call) (any, error) { return api.ReconcileStatusResult{Services: []api.DriftStatus{}}, nil },
		ListFilter: module.FieldItems(
			api.OpServiceShow, module.Service,
			func(r api.ReconcileStatusResult) []api.DriftStatus { return r.Services },
			func(r api.ReconcileStatusResult, kept []api.DriftStatus) api.ReconcileStatusResult {
				r.Services = kept
				return r
			},
			func(s api.DriftStatus) string { return s.Name },
		),
	}
}

func TestDescribedOfEncodesByOp(t *testing.T) {
	a := map[string]string{"kind": module.Service, "type": module.Service, "name": "alpha", "id": "alpha"}
	b := map[string]string{"kind": module.Service, "type": module.Service, "name": "beta", "id": "beta"}

	for _, op := range []api.Op{api.OpReconcilePlan, api.OpReconcileStatus, api.OpReconcileApply} {
		in := module.WithAttrs(module.Service, "", a, b)
		out := describedOf(op, in)
		if out.Service != nil || out.Proposed != nil || len(out.Services) != 2 {
			t.Fatalf("%s: want Services[2], got %+v", op, out)
		}
		rt := resourceOfDescribed(out)
		if rt.ID != "" || !reflect.DeepEqual(rt.StateAttrs(), in.StateAttrs()) {
			t.Fatalf("%s round-trip: %+v", op, rt)
		}
	}
	for _, op := range []api.Op{api.OpServiceCreate, api.OpServiceUpdate} {
		out := describedOf(op, module.WithAttrs(module.Service, "alpha", a, b))
		if out.Service == nil || out.Proposed == nil || len(out.Services) != 0 {
			t.Fatalf("%s: want Service+Proposed, got %+v", op, out)
		}
	}
	for _, op := range []api.Op{api.OpReconcilePlan, api.OpReconcileStatus} {
		emptyRes := module.KindResource(module.Service)
		emptyRes.SetStates()
		empty := describedOf(op, emptyRes)
		rt := resourceOfDescribed(empty)
		if rt.Type != module.Service || rt.ID != "" || len(rt.StateAttrs()) != 0 {
			t.Fatalf("%s empty round-trip injected fake attrs: %+v", op, rt)
		}
	}
}

func TestRemoteUnnamedPlanSingleDescribeAndShowMap(t *testing.T) {
	pub := map[string]string{"kind": module.Service, "name": "pub-svc"}
	sec := map[string]string{"kind": module.Service, "name": "secret-svc"}
	node := &scriptedNode{
		local: "hub",
		desc: api.NodeDescribed{
			Kind:     module.Service,
			Services: []map[string]string{pub, sec},
		},
		onFwd: func(req api.Request) api.Response {
			raw, _ := json.Marshal(api.PlanResult{
				Digest:   "abc",
				Services: []api.ServicePlan{{Name: "pub-svc"}, {Name: "secret-svc"}},
			})
			return api.Response{ID: req.ID, OK: true, Result: raw}
		},
	}
	pdp := newTestPDP(hostfake.NewClock(time.Unix(100, 0)), port.AccessGrant{
		ID: "g-pub", Account: "alice", Source: port.GrantDirect,
		Rules: []dpol.Rule{
			{Effect: dpol.EffectAllow, Actions: []string{string(api.OpReconcilePlan)}, Fields: dpol.AllFields()},
			{Effect: dpol.EffectAllow, Actions: []string{string(api.OpServiceShow), string(api.OpReconcileApply)}, When: []dpol.Cond{eqStrCond("resource.name", "pub-svc")}, Fields: dpol.AllFields()},
		},
	})
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpReconcilePlan:  testPlanOpDef(nil),
			api.OpServiceShow:    {Op: api.OpServiceShow, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Read},
			api.OpReconcileApply: {Op: api.OpReconcileApply, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Write},
		},
		PDP: pdp, Audit: &memAudit{}, Contract: "fp", Node: node,
	}
	res, _ := run(d, module.Caller{User: "alice", Via: "cli"}, api.Request{
		ID: "1", Op: api.OpReconcilePlan, Params: json.RawMessage(`{}`), NodeID: "spoke-1",
	})
	if !res.OK {
		t.Fatalf("remote plan failed: %+v", res)
	}
	if node.descN != 1 {
		t.Fatalf("expected exactly 1 describe (no follow-up or filter re-describe), got %d", node.descN)
	}
	if len(node.fwds) != 1 || len(node.dropped) != 0 {
		t.Fatalf("expected 1 ForwardOp and 0 DropPlan, got fwds=%d dropped=%v", len(node.fwds), node.dropped)
	}
	ctrl := node.fwds[0].Acting.Control
	if ctrl.Apply || !ctrl.Show["pub-svc"] || ctrl.Show["secret-svc"] {
		t.Fatalf("unexpected Acting.Control: %+v", ctrl)
	}
	var out api.PlanResult
	if err := json.Unmarshal(res.Result, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Services) != 1 || out.Services[0].Name != "pub-svc" || out.ID != "" || out.Digest != "" {
		t.Fatalf("unexpected filtered plan: %+v", out)
	}
}

func TestRemoteEmptyPlanAndStatusNoDescribeError(t *testing.T) {
	pdp := newTestPDP(hostfake.NewClock(time.Unix(100, 0)), port.AccessGrant{
		ID: "g-all", Account: "alice", Source: port.GrantDirect,
		Rules: []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{string(api.OpReconcilePlan), string(api.OpReconcileStatus), string(api.OpServiceShow)}, Fields: dpol.AllFields()}},
	})
	for _, tc := range []struct {
		op   api.Op
		body json.RawMessage
	}{
		{api.OpReconcilePlan, json.RawMessage(`{"services":[]}`)},
		{api.OpReconcileStatus, json.RawMessage(`{"services":[]}`)},
	} {
		node := &scriptedNode{
			local: "hub",
			desc:  api.NodeDescribed{Kind: module.Service},
		}
		d := &Dispatcher{
			Ops: map[api.Op]module.OpDef{
				api.OpReconcilePlan:   testPlanOpDef(nil),
				api.OpReconcileStatus: testStatusOpDef(),
				api.OpServiceShow:     {Op: api.OpServiceShow, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Read},
			},
			PDP: pdp, Audit: &memAudit{}, Contract: "fp", Node: node,
		}
		res, _ := run(d, module.Caller{User: "alice", Via: "cli"}, api.Request{
			ID: "1", Op: tc.op, Params: json.RawMessage(`{}`), NodeID: "spoke-1",
		})
		if !res.OK || node.descN != 1 {
			t.Fatalf("%s empty remote scope failed: ok=%v err=%+v descN=%d", tc.op, res.OK, res.Error, node.descN)
		}
	}
}

func TestRemotePlanConcurrentApplyRevokeDropsPlan(t *testing.T) {
	pub := map[string]string{"kind": module.Service, "name": "pub-svc"}
	repo := &fakeAuthzRepo{
		rev: 1,
		grants: []port.AccessGrant{{
			ID: "g-admin", Account: "alice", Source: port.GrantDirect,
			Rules: []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{string(api.OpReconcilePlan), string(api.OpServiceShow), string(api.OpReconcileApply)}, Fields: dpol.AllFields()}},
		}},
	}
	pdp := &authz.PDP{Store: repo, Clock: hostfake.NewClock(time.Unix(100, 0)), Metas: testOpMetas(nil)}
	node := &scriptedNode{
		local: "hub",
		desc: api.NodeDescribed{
			Kind:     module.Service,
			Services: []map[string]string{pub},
		},
	}
	node.onFwd = func(req api.Request) api.Response {
		// Revoke reconcile.apply mid-execution without touching service.show.
		repo.rev = 2
		repo.grants = []port.AccessGrant{{
			ID: "g-no-apply", Account: "alice", Source: port.GrantDirect,
			Rules: []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{string(api.OpReconcilePlan), string(api.OpServiceShow)}, Fields: dpol.AllFields()}},
		}}
		raw, _ := json.Marshal(api.PlanResult{
			ID: "p-issued", ExpiresAt: 999, Digest: "dig",
			Services: []api.ServicePlan{{Name: "pub-svc"}},
		})
		return api.Response{ID: req.ID, OK: true, Result: raw}
	}
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpReconcilePlan:  testPlanOpDef(nil),
			api.OpServiceShow:    {Op: api.OpServiceShow, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Read},
			api.OpReconcileApply: {Op: api.OpReconcileApply, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Write},
		},
		PDP: pdp, Audit: &memAudit{}, Contract: "fp", Node: node,
	}
	res, _ := run(d, module.Caller{User: "alice", Via: "cli"}, api.Request{
		ID: "1", Op: api.OpReconcilePlan, Params: json.RawMessage(`{}`), NodeID: "spoke-1",
	})
	if !res.OK {
		t.Fatalf("expected OK after apply revoke strip, got %+v", res)
	}
	if node.descN != 1 {
		t.Fatalf("expected 1 describe even on authz revision change, got %d", node.descN)
	}
	var out api.PlanResult
	if err := json.Unmarshal(res.Result, &out); err != nil {
		t.Fatal(err)
	}
	if out.ID != "" || out.ExpiresAt != 0 || out.Digest != "dig" {
		t.Fatalf("expected stripped ID/ExpiresAt with kept Digest, got %+v", out)
	}
	if len(node.fwds) != 1 {
		t.Fatalf("expected exactly 1 ForwardOp (DropPlan uses StreamDropPlan), got %d", len(node.fwds))
	}
	if len(node.dropped) != 1 || node.dropped[0] != "p-issued" {
		t.Fatalf("expected DropPlan p-issued via StreamDropPlan, got %v", node.dropped)
	}
}

func TestSpokeExecuteMissingShowMapFailClosed(t *testing.T) {
	sawAllowed := true
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpReconcilePlan: testPlanOpDef(func(c *module.Call) (any, error) {
				sawAllowed = c.Grant.Hub.AllowsShow("web")
				return api.PlanResult{Services: []api.ServicePlan{}}, nil
			}),
		},
		PDP: panicPDP{}, Audit: &memAudit{},
	}
	var last api.Response
	d.Execute(context.Background(), "req-spoke", api.Request{
		ID: "1", Op: api.OpReconcilePlan, Params: json.RawMessage(`{}`),
		Acting: &api.Acting{Account: "alice", Control: &api.Control{Allow: true, Apply: true}},
	}, func(r api.Response) bool { last = r; return true })
	if !last.OK || sawAllowed {
		t.Fatalf("missing Show map must fail closed: ok=%v sawAllowed=%v", last.OK, sawAllowed)
	}
}

func TestFollowUpRejectsNamelessAndStillRevokesNamed(t *testing.T) {
	repo := &fakeAuthzRepo{
		rev: 1,
		grants: []port.AccessGrant{{
			ID: "g1", Account: "alice", Source: port.GrantDirect,
			Rules: []dpol.Rule{
				{Effect: dpol.EffectAllow, Actions: []string{string(api.OpReconcilePlan)}, Fields: dpol.AllFields()},
				{Effect: dpol.EffectAllow, Actions: []string{string(api.OpServiceShow)}, When: []dpol.Cond{eqStrCond("resource.name", "pub-svc")}, Fields: dpol.AllFields()},
			},
		}},
	}
	pdp := &authz.PDP{Store: repo, Clock: hostfake.NewClock(time.Unix(100, 0)), Metas: testOpMetas(nil)}
	node := &scriptedNode{
		local: "hub",
		desc: api.NodeDescribed{
			Kind:     module.Service,
			Services: []map[string]string{{"kind": module.Service, "name": "pub-svc"}},
		},
	}
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpReconcilePlan:  testPlanOpDef(nil),
			api.OpServiceShow:    {Op: api.OpServiceShow, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Read},
			api.OpReconcileApply: {Op: api.OpReconcileApply, Meta: api.OpMeta{Mode: api.ModeAuthorized}, Effect: module.Write},
		},
		PDP: pdp, Audit: &memAudit{}, Contract: "fp", Node: node,
	}
	caller := module.Caller{User: "alice", Via: "cli"}
	params := &api.ReconcilePlanParams{Services: []string{"pub-svc"}}
	raw := json.RawMessage(`{"services":["pub-svc"]}`)
	if _, err := d.Decide(context.Background(), caller, "spoke-1", string(api.OpReconcilePlan), params, raw); err != nil {
		t.Fatalf("initial Decide failed: %v", err)
	}
	// Withdraw service.show for pub-svc while keeping reconcile.plan collection open.
	repo.rev = 2
	repo.grants = []port.AccessGrant{{
		ID: "g2", Account: "alice", Source: port.GrantDirect,
		Rules: []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{string(api.OpReconcilePlan)}, Fields: dpol.AllFields()}},
	}}
	if _, err := d.Decide(context.Background(), caller, "spoke-1", string(api.OpReconcilePlan), params, raw); err == nil || fault.KindOf(err) != fault.NotFound {
		t.Fatalf("expected NotFound when named service became hidden, got %v", err)
	}
	// Nameless scope fact fails closed with AIR-INTERNAL.
	node.desc.Services = []map[string]string{{"kind": module.Service}}
	if _, err := d.Decide(context.Background(), caller, "spoke-1", string(api.OpReconcilePlan), params, raw); err == nil || module.Code(err) != api.CodeInternal {
		t.Fatalf("expected AIR-INTERNAL for nameless scope fact, got %v", err)
	}
}
