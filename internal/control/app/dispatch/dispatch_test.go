package dispatch

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/sha256hex"
	"github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

type memAudit struct{ records []audit.Record }

func (a *memAudit) Append(_ context.Context, r audit.Record) (int64, error) {
	a.records = append(a.records, r)
	return int64(len(a.records)), nil
}

type fakeClock struct{ now int64 }

func (c *fakeClock) Now() time.Time { return time.Unix(c.now, 0) }

type fakeAuthzRepo struct {
	rev    int64
	grants []port.AccessGrant
}

func (r *fakeAuthzRepo) Read(_ context.Context, fn func(authz.Repo) error) error  { return fn(r) }
func (r *fakeAuthzRepo) Write(_ context.Context, fn func(authz.Repo) error) error { return fn(r) }
func (r *fakeAuthzRepo) AuthzRevision() (int64, error)                            { return r.rev, nil }
func (r *fakeAuthzRepo) Account(u string) (port.Account, error)                   { return port.Account{User: u}, nil }
func (r *fakeAuthzRepo) GrantsOf(string) ([]port.AccessGrant, error)              { return r.grants, nil }
func (r *fakeAuthzRepo) Current([]string) ([]port.RoleVersion, error)             { return nil, nil }
func (r *fakeAuthzRepo) GroupsOf(string) ([]string, error)                        { return nil, nil }
func (r *fakeAuthzRepo) AttrsOf(string) (map[string]string, error)                { return nil, nil }

type testOpMetas map[api.Op]module.OpDef

func (m testOpMetas) OpMetas(context.Context) (map[string]schema.ActionMeta, error) {
	out := make(map[string]schema.ActionMeta, len(api.Ops)+len(m)+10)
	for op, spec := range api.Ops {
		if meta, ok := module.OpMetaOf(op, spec.Meta); ok {
			out[string(op)] = meta
		}
	}
	defaults := map[api.Op]schema.ActionMeta{
		api.OpIdentityLogin:     {Name: string(api.OpIdentityLogin), Mode: schema.ModeAnonymous},
		api.OpIdentityPasswd:    {Name: string(api.OpIdentityPasswd), Mode: schema.ModeAuthorized, AllowedRelations: []string{"owner"}},
		api.OpIdentityWhoami:    {Name: string(api.OpIdentityWhoami), Mode: schema.ModeSelf},
		api.OpSystemEvents:      {Name: string(api.OpSystemEvents), Mode: schema.ModeAuthorized},
		api.OpServiceCandidates: {Name: string(api.OpServiceCandidates), Mode: schema.ModeAuthorized, ExplicitOnly: true},
		api.OpServiceShow:       {Name: string(api.OpServiceShow), Mode: schema.ModeAuthorized},
		api.OpServiceLogs:       {Name: string(api.OpServiceLogs), Mode: schema.ModeAuthorized},
		api.OpHostUserShow:      {Name: string(api.OpHostUserShow), Mode: schema.ModeAuthorized},
		api.OpReconcilePlan:     {Name: string(api.OpReconcilePlan), Mode: schema.ModeAuthorized},
		api.OpReconcileStatus:   {Name: string(api.OpReconcileStatus), Mode: schema.ModeAuthorized},
		api.OpReconcileApply:    {Name: string(api.OpReconcileApply), Mode: schema.ModeAuthorized},
	}
	for op, meta := range defaults {
		out[string(op)] = meta
	}
	for op, def := range m {
		meta := def.Meta
		if meta.Name == "" {
			meta.Name = string(op)
		}
		out[string(op)] = meta
	}
	return out, nil
}

func newTestPDP(clk *fakeClock, grants ...port.AccessGrant) *authz.Policy {
	return &authz.Policy{
		Store: &fakeAuthzRepo{rev: 1, grants: grants},
		Clock: clk,
		Metas: testOpMetas(nil),
	}
}

func run(d *Dispatcher, caller module.Caller, req api.Request) (api.Response, []audit.Record) {
	a := d.Audit.(*memAudit)
	before := len(a.records)
	var last api.Response
	d.Dispatch(context.Background(), caller, "req-1", req, func(r api.Response) bool { last = r; return true })
	return last, a.records[before:]
}

func TestSensitiveLoginProjectionDropsPassword(t *testing.T) {
	handlerCalls := 0
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpIdentityLogin: {
				Op: api.OpIdentityLogin, Meta: schema.ActionMeta{Mode: schema.ModeAnonymous}, Effect: module.Write, Confirm: api.ConfirmStandard,
				Resource: module.NoResource,
				Handler: func(*module.Call) (any, error) {
					handlerCalls++
					return api.LoginResult{Token: "t", Account: "alice"}, nil
				},
			},
		},
		PDP: newTestPDP(&fakeClock{now: 100}), Audit: &memAudit{}, Contract: "fp",
	}
	raw := []byte(`{"account":"alice","password":"hunter2","totp":"123456"}`)
	res, records := run(d, module.Caller{Via: "web"}, api.Request{ID: "1", Op: api.OpIdentityLogin, Params: raw})
	if !res.OK || handlerCalls != 1 {
		t.Fatalf("login response = %+v calls=%d", res, handlerCalls)
	}
	var intent *audit.Record
	for i := range records {
		if records[i].Phase == audit.Intent {
			intent = &records[i]
		}
	}
	if intent == nil {
		t.Fatal("no intent record")
	}
	if strings.Contains(intent.Body, "hunter2") || strings.Contains(intent.Body, "123456") {
		t.Fatalf("password leaked into audit body: %s", intent.Body)
	}
	if !strings.Contains(intent.Body, "alice") {
		t.Fatalf("safe account missing from body: %s", intent.Body)
	}
	if intent.Request != sha256hex.Sum([]byte(intent.Body)) {
		t.Fatalf("request digest is not the hash of the saved body")
	}
}

func TestSensitiveDenyKeepsProjection(t *testing.T) {
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpIdentityPasswd: {
				Op: api.OpIdentityPasswd, Meta: schema.ActionMeta{Mode: schema.ModeAuthorized, AllowedRelations: []string{"owner"}}, Effect: module.Write, Confirm: api.ConfirmStandard,
				Resource: func(_ context.Context, _ module.Caller, params any) (module.Resource, error) {
					u := params.(*api.PasswdParams).Account
					return module.OwnedResource(module.Account, u, u), nil
				},
				Handler: func(*module.Call) (any, error) { t.Fatal("handler must not run"); return nil, nil },
			},
		},
		PDP: newTestPDP(&fakeClock{now: 100}), Audit: &memAudit{}, Contract: "fp",
	}
	res, records := run(d, module.Caller{User: "alice", Via: "cli"}, api.Request{
		ID: "1", Op: api.OpIdentityPasswd, Params: []byte(`{"account":"bob","password":"pw"}`),
	})
	if res.OK || res.Error == nil || res.Error.Code != api.CodeDenied {
		t.Fatalf("expected deny, got %+v", res)
	}
	var intent *audit.Record
	for i := range records {
		if records[i].Phase == audit.Intent {
			intent = &records[i]
		}
	}
	if intent == nil || intent.Decision != "deny" {
		t.Fatalf("intent = %+v", intent)
	}
	if strings.Contains(intent.Body, "pw") {
		t.Fatalf("password leaked on deny: %s", intent.Body)
	}
	if !strings.Contains(intent.Body, "bob") {
		t.Fatalf("safe fields dropped on deny: %s", intent.Body)
	}
}

func TestContractMismatchStillProjectsSensitiveParams(t *testing.T) {
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpIdentityPasswd: {
				Op: api.OpIdentityPasswd, Meta: schema.ActionMeta{Mode: schema.ModeAuthorized, AllowedRelations: []string{"owner"}}, Effect: module.Write, Confirm: api.ConfirmStandard,
				Resource: func(_ context.Context, _ module.Caller, params any) (module.Resource, error) {
					u := params.(*api.PasswdParams).Account
					return module.OwnedResource(module.Account, u, u), nil
				},
				Handler: func(*module.Call) (any, error) { t.Fatal("must not run"); return nil, nil },
			},
		},
		PDP: newTestPDP(&fakeClock{now: 100}), Audit: &memAudit{}, Contract: "expected-fp",
	}
	res, records := run(d, module.Caller{User: "alice", Via: "web"}, api.Request{
		ID: "1", Op: api.OpIdentityPasswd, Params: []byte(`{"account":"alice","password":"new-secret"}`),
		Contract: "stale-fp", Confirm: "standard:identity.passwd",
	})
	if res.OK || res.Error == nil || res.Error.Code != api.CodeContract {
		t.Fatalf("expected contract error, got %+v", res)
	}
	var intent *audit.Record
	for i := range records {
		if records[i].Phase == audit.Intent {
			intent = &records[i]
		}
	}
	if intent == nil {
		t.Fatal("no intent")
	}
	if strings.Contains(intent.Body, "new-secret") {
		t.Fatalf("password leaked on contract mismatch: %s", intent.Body)
	}
	if !strings.Contains(intent.Body, "alice") {
		t.Fatalf("safe account missing on contract mismatch: %s", intent.Body)
	}
}

func TestNonSensitiveHashesRawParams(t *testing.T) {
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpIdentityWhoami: {
				Op: api.OpIdentityWhoami, Meta: schema.ActionMeta{Mode: schema.ModeSelf}, Effect: module.Read,
				Resource: module.NoResource,
				Handler:  func(*module.Call) (any, error) { return api.WhoamiResult{Account: "alice"}, nil },
			},
		},
		PDP: newTestPDP(&fakeClock{now: 100}), Audit: &memAudit{}, Contract: "fp",
	}
	params := json.RawMessage(`{}`)
	res, records := run(d, module.Caller{User: "alice", Via: "cli"}, api.Request{ID: "1", Op: api.OpIdentityWhoami, Params: params})
	if !res.OK {
		t.Fatalf("whoami failed: %+v", res)
	}
	var intent *audit.Record
	for i := range records {
		if records[i].Phase == audit.Intent {
			intent = &records[i]
		}
	}
	if intent == nil || intent.Body != "" {
		t.Fatalf("non-sensitive intent should have empty body: %+v", intent)
	}
	if intent.Request != sha256hex.Sum(params) {
		t.Fatalf("digest = %s want %s", intent.Request, sha256hex.Sum(params))
	}
}

// TestStreamRefreshesFieldsOnTempGrantExpiry verifies that when a temporary
// grant expires mid-stream without advancing authz_revision, still() refreshes
// grant.Decision so emitted frames are cropped to the narrower remaining Fields.
func TestStreamRefreshesFieldsOnTempGrantExpiry(t *testing.T) {
	clk := &fakeClock{now: 100}
	pdp := newTestPDP(clk,
		port.AccessGrant{
			ID: "direct-narrow", Account: "alice", Source: port.GrantDirect,
			Rules: []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"system.events"}, Fields: schema.SomeFields("kind")}},
		},
		port.AccessGrant{
			ID: "temp-wide", Account: "alice", Source: port.GrantTemporary,
			NotBefore: 100, NotAfter: 150,
			Rules: []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"system.events"}, Fields: schema.SomeFields("kind", "subject")}},
		},
	)
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpSystemEvents: {
				Op:       api.OpSystemEvents,
				Meta:     schema.ActionMeta{Mode: schema.ModeAuthorized},
				Effect:   module.Read,
				Resource: module.NoResource,
				Handler: func(c *module.Call) (any, error) {
					// First emit at t=100: both kind and subject allowed
					if err := c.Emit([]api.Event{{Kind: "a", Subject: "secret-1"}}); err != nil {
						return nil, err
					}
					// Advance clock past temp-wide NotAfter=150 (same authz_revision=1!)
					clk.now = 160
					// Second emit at t=160: must refresh Decision to ["kind"] only
					if err := c.Emit([]api.Event{{Kind: "b", Subject: "secret-2"}}); err != nil {
						return nil, err
					}
					return []api.Event{{Kind: "done", Subject: "secret-3"}}, nil
				},
			},
		},
		PDP: pdp, Audit: &memAudit{}, Contract: "fp",
	}
	var frames []api.Response
	d.Dispatch(context.Background(), module.Caller{User: "alice", Via: "cli"}, "req-stream", api.Request{
		ID: "1", Op: api.OpSystemEvents, Params: json.RawMessage(`{}`),
	}, func(r api.Response) bool { frames = append(frames, r); return true })
	if len(frames) != 3 {
		t.Fatalf("expected 3 frames, got %d: %+v", len(frames), frames)
	}
	if !strings.Contains(string(frames[0].Result), "secret-1") {
		t.Fatalf("first frame should include subject before expiry: %s", frames[0].Result)
	}
	if strings.Contains(string(frames[1].Result), "secret-2") {
		t.Fatalf("second frame leaked subject after temp grant expired: %s", frames[1].Result)
	}
	if strings.Contains(string(frames[2].Result), "secret-3") {
		t.Fatalf("final frame leaked subject after temp grant expired: %s", frames[2].Result)
	}
}

type fakeNodeForwarder struct{ local string }

func (f fakeNodeForwarder) IsLocal(nodeID string) bool { return nodeID == "" || nodeID == f.local }
func (f fakeNodeForwarder) LocalID() string            { return f.local }
func (f fakeNodeForwarder) ForwardOp(context.Context, string, api.Request, func(api.Response) bool) api.Response {
	return api.Response{}
}
func (f fakeNodeForwarder) Describe(context.Context, string, api.NodeDescribeParams) (api.NodeDescribed, error) {
	return api.NodeDescribed{}, nil
}
func (f fakeNodeForwarder) OpenSession(context.Context, string, api.Request) (net.Conn, error) {
	return nil, nil
}
func (f fakeNodeForwarder) DropPlan(context.Context, string, string) error { return nil }

func TestNoOpenRemoteUnclaimedItemsPreserved(t *testing.T) {
	pdp := newTestPDP(&fakeClock{now: 100},
		port.AccessGrant{
			ID: "g1", Account: "alice", Source: port.GrantDirect,
			Rules: []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{string(api.OpServiceCandidates)}, Fields: schema.AllFields()}},
		},
	)
	d := &Dispatcher{
		Ops: map[api.Op]module.OpDef{
			api.OpServiceCandidates: {
				Op:       api.OpServiceCandidates,
				Meta:     schema.ActionMeta{Mode: schema.ModeAuthorized, ExplicitOnly: true},
				Effect:   module.Read,
				Resource: module.NoResource,
				Items: &module.ListItems{
					Op:     api.OpServiceShow,
					Kind:   module.Service,
					NoOpen: true,
					Names: func(res any) []string {
						r := res.(api.CandidatesResult)
						var names []string
						for _, x := range r.Candidates {
							if x.Service != "" {
								names = append(names, x.Service)
							}
						}
						return names
					},
					Keep: func(res any, keep func(string) bool) any {
						r := res.(api.CandidatesResult)
						var out []api.Candidate
						for _, x := range r.Candidates {
							if x.Service == "" || keep(x.Service) {
								out = append(out, x)
							}
						}
						r.Candidates = out
						return r
					},
				},
			},
		},
		PDP: pdp, Audit: &memAudit{}, Contract: "fp",
		Node: fakeNodeForwarder{local: "local"},
	}
	snap := pdp.Snapshot(context.Background(), module.Caller{User: "alice", Via: "cli"})
	// When all remote candidates are unclaimed (Names returns empty), custom Keep
	// must still preserve every unclaimed item.
	in := api.CandidatesResult{Candidates: []api.Candidate{{Source: "unit", Summary: api.Text{Key: "unclaimed-1"}}, {Source: "unit", Summary: api.Text{Key: "unclaimed-2"}}}}
	got, err := d.filterOnce(context.Background(), module.Caller{User: "alice", Via: "cli"}, "spoke-1", snap, d.Ops[api.OpServiceCandidates], in)
	if err != nil {
		t.Fatalf("filterOnce remote unclaimed: %v", err)
	}
	out := got.(api.CandidatesResult)
	if len(out.Candidates) != 2 {
		t.Fatalf("expected both unclaimed remote candidates preserved, got %+v", out.Candidates)
	}
}
