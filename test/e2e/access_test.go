package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	ctlmodule "github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// wantRule is the effect and confirmation tier the operation tables give
// an operation: the definition's for the control service's, the operation
// table's for the host agent's.
func wantRule(w *world.World, op api.Op) (api.Effect, api.ConfirmTier) {
	if d, ok := w.CTL.Dispatcher.Ops[op]; ok {
		switch d.Effect {
		case ctlmodule.Write:
			return api.EffectWrite, d.Confirm.Tier()
		case ctlmodule.SelfService:
			return api.EffectSelfService, d.Confirm.Tier()
		}
		return api.EffectRead, d.Confirm.Tier()
	}
	spec := api.Ops[op]
	return spec.Effect, spec.Confirm.Tier()
}

func capabilities(t *testing.T, w *world.World, user string) api.CapabilitiesResult {
	t.Helper()
	var c api.CapabilitiesResult
	w.Must(user, api.OpAccessCapabilities, api.Empty{}, &c)
	return c
}

// access.capabilities: every operation once, with the op tables' effect
// and confirmation tier; an administrator may run everything an account
// can send (the internal operations no account may); an account without
// roles only the self class, the entries and its own resources.
func TestCapabilities(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	admin := capabilities(t, w, "alice")
	if admin.Caller.Account != "alice" || !slices.Equal(admin.Caller.Roles, []string{"admin"}) || admin.WebReadOnly || admin.AuthzRevision == 0 {
		t.Fatalf("admin snapshot: %+v", admin.Caller)
	}
	if len(admin.Ops) != len(api.Ops) {
		t.Fatalf("%d verdicts for %d operations", len(admin.Ops), len(api.Ops))
	}
	for op := range api.Ops {
		v, ok := admin.Ops[string(op)]
		if !ok {
			t.Fatalf("no verdict for %s", op)
		}
		if e, c := wantRule(w, op); v.Effect != e || v.Confirm != c {
			t.Errorf("%s: effect %s confirm %s, want %s %s", op, v.Effect, v.Confirm, e, c)
		}
		if !v.Allow && v.ReasonCode != authz.ReasonInternalOnly {
			t.Errorf("admin denied %s: %s", op, v.ReasonCode)
		}
		if v.Allow && v.ReasonCode != "" {
			t.Errorf("%s: an allowed verdict with reason %s", op, v.ReasonCode)
		}
	}
	for _, op := range []api.Op{api.OpSettingSet, api.OpSettingReset} {
		if v := admin.Ops[string(op)]; v.Effect != api.EffectSelfService || v.Confirm != api.ConfirmTierNone {
			t.Errorf("%s: %+v", op, v)
		}
	}
	revokeRole(t, w, "alice", "bob", "member")
	bob := capabilities(t, w, "bob")
	if len(bob.Caller.Roles) != 0 || bob.AuthzRevision <= admin.AuthzRevision {
		t.Fatalf("bob without roles: %+v at %d (before %d)", bob.Caller, bob.AuthzRevision, admin.AuthzRevision)
	}
	for op, v := range bob.Ops {
		d, local := w.CTL.Dispatcher.Ops[api.Op(op)]
		switch {
		case local && (d.Meta.Mode == api.ModeSelf || d.Meta.Mode == api.ModeAnonymous):
			if !v.Allow {
				t.Errorf("bob denied %s of mode %s: %s", op, d.Meta.Mode, v.ReasonCode)
			}
		case local && d.Meta.AllowsRelation("owner"):
			// his own resource (the caller's by default) or none named
		case v.Allow:
			t.Errorf("bob without roles allowed %s", op)
		case v.ReasonCode != authz.ReasonNoRole && v.ReasonCode != authz.ReasonInternalOnly:
			t.Errorf("bob denied %s for %s", op, v.ReasonCode)
		}
	}
}

// dispatched reports whether the dispatcher lets user run a read-only
// operation on params (anything but AIR-DENIED).
func dispatched(w *world.World, c ctlmodule.Caller, op api.Op, params any) bool {
	raw, _ := json.Marshal(params)
	var last api.Response
	w.CTL.Dispatcher.Dispatch(context.Background(), c, "prop", api.Request{ID: "1", Op: op, Params: raw, Contract: w.CTL.Dispatcher.Contract}, func(r api.Response) bool {
		last = r
		return true
	})
	return last.Error == nil || last.Error.Code != api.CodeDenied
}

// The one decision: for every operation and resource (none, one that does
// not exist, existing ones) and every subject (an administrator, an
// account of the user role, one without roles, a disabled one),
// access.check, access.explain and the dispatcher (for the read
// operations, which the test can run) agree; capabilities equals the
// check on no resource; the batch has one revision.
func TestOneDecision(t *testing.T) {
	t.Parallel()
	resources := []string{"", "nothing-here", "web", "bob", "alice"}
	var ops []api.Op
	for op := range api.Ops {
		ops = append(ops, op)
	}
	slices.Sort(ops)
	var allItems []api.AccessCheckItem
	for _, op := range ops {
		if op == api.OpStateTarget {
			continue // the host agent's dispatcher answers it to the control service only
		}
		for _, r := range resources {
			if r != "" && api.Ops[op].Resource.Field == "" {
				continue
			}
			allItems = append(allItems, api.AccessCheckItem{Op: string(op), Resource: r})
		}
	}
	const shards = 4
	for _, u := range []string{"alice", "bob", "ops"} {
		for s := range shards {
			start := len(allItems) * s / shards
			end := len(allItems) * (s + 1) / shards
			shard := allItems[start:end]
			t.Run(fmt.Sprintf("%s/%d", u, s), func(t *testing.T) {
				t.Parallel()
				w := world.New(t)
				w.Must("alice", api.OpServiceRegister, api.ServiceRegisterParams{Name: "web", Ref: sdRef("web.service")}, nil)
				revokeRole(t, w, "alice", "ops", "member")
				var who api.WhoamiResult
				w.Must(u, api.OpIdentityWhoami, api.Empty{}, &who)
				caller := ctlmodule.Caller{UID: who.UID, User: who.Account, Host: who.Host, Via: "cli"}
				caps := capabilities(t, w, u)
				for i := 0; i < len(shard); i += api.AccessCheckMax {
					batch := shard[i:min(i+api.AccessCheckMax, len(shard))]
					var res api.AccessCheckResult
					w.Must(u, api.OpAccessCheck, api.AccessCheckParams{Items: batch}, &res)
					if len(res.Results) != len(batch) {
						t.Fatalf("%d results for %d items", len(res.Results), len(batch))
					}
					for j, it := range batch {
						got := res.Results[j]
						op := api.Op(it.Op)
						var ex api.AccessExplainResult
						w.Must(u, api.OpAccessExplain, api.AccessExplainParams{Op: it.Op, Resource: it.Resource}, &ex)
						if ex.Decision.Allow != got.Allow || (!got.Allow && ex.Decision.ReasonCode != got.ReasonCode) {
							t.Errorf("%s %s %q: check %+v, explain %+v", u, op, it.Resource, got, ex.Decision)
						}
						if it.Resource == "" && caps.Ops[it.Op] != got {
							t.Errorf("%s %s: capabilities %+v, check %+v", u, op, caps.Ops[it.Op], got)
						}
						d, local := w.CTL.Dispatcher.Ops[op]
						if local && d.Effect == ctlmodule.Read && op != api.OpSystemEvents && op != api.OpNodeTelemetryStream {
							params, err := api.Ops[op].Params(op, it.Resource)
							if err != nil {
								t.Fatal(err)
							}
							if run := dispatched(w, caller, op, params); run != got.Allow {
								t.Errorf("%s %s %q: dispatcher runs %v, check allows %v", u, op, it.Resource, run, got.Allow)
							}
						}
					}
				}
			})
		}
	}
	// a disabled account: everything refused, for its reason
	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		w := world.New(t)
		w.Must("alice", api.OpIdentityAccountDisable, api.NameParams{Name: "bob"}, nil)
		var res api.AccessCheckResult
		err := w.As("bob", api.OpAccessCheck, api.AccessCheckParams{Items: []api.AccessCheckItem{{Op: string(api.OpServiceList)}}}, &res)
		if err != nil {
			if c := world.Code(err); c != api.CodeDenied {
				t.Fatalf("disabled account error code = %s, want %s (%v)", c, api.CodeDenied, err)
			}
		} else {
			if len(res.Results) != 1 {
				t.Fatalf("disabled account results len = %d, want 1", len(res.Results))
			}
			for _, v := range res.Results {
				if v.Allow {
					t.Errorf("a disabled account allowed: %+v", v)
				}
			}
		}
	})
}

func TestCheckLimits(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	items := make([]api.AccessCheckItem, api.AccessCheckMax+1)
	for i := range items {
		items[i] = api.AccessCheckItem{Op: string(api.OpServiceList)}
	}
	if c := world.Code(w.As("bob", api.OpAccessCheck, api.AccessCheckParams{Items: items}, nil)); c != api.CodeInvalid {
		t.Fatalf("%d items: %s", len(items), c)
	}
	var res api.AccessCheckResult
	w.Must("bob", api.OpAccessCheck, api.AccessCheckParams{Items: items[:api.AccessCheckMax]}, &res)
	if len(res.Results) != api.AccessCheckMax || res.AuthzRevision == 0 {
		t.Fatalf("%d results at %d", len(res.Results), res.AuthzRevision)
	}
	for _, bad := range []api.AccessCheckItem{{Op: "no.such.op"}, {Op: string(api.OpServiceList), Resource: "web"}} {
		if c := world.Code(w.As("bob", api.OpAccessCheck, api.AccessCheckParams{Items: []api.AccessCheckItem{bad}}, nil)); c != api.CodeInvalid {
			t.Errorf("%+v: %s", bad, c)
		}
	}
	// both facts ops are audited like every op, and run in the read-only mode
	recs := w.AuthzAudit("alice", api.AuditQuery{Op: "access.", Kind: "result", Limit: 500})
	seen := map[string]bool{}
	for _, r := range recs {
		seen[r.Op] = true
	}
	if !seen[string(api.OpAccessCheck)] {
		t.Errorf("access.check not audited: %+v", seen)
	}
	w.CTL.Dispatcher.WebReadOnly = true
	defer func() { w.CTL.Dispatcher.WebReadOnly = false }()
	web := ctlmodule.Caller{User: "bob", Host: "bob", Via: "web"}
	for _, op := range []api.Op{api.OpAccessCapabilities, api.OpAccessCheck} {
		if !dispatched(w, web, op, api.AccessCheckParams{}) {
			t.Errorf("%s refused in the read-only mode", op)
		}
	}
	var c api.CapabilitiesResult
	raw, _ := json.Marshal(api.Empty{})
	w.CTL.Dispatcher.Dispatch(context.Background(), web, "ro", api.Request{ID: "1", Op: api.OpAccessCapabilities, Params: raw, Contract: w.CTL.Dispatcher.Contract}, func(r api.Response) bool {
		_ = json.Unmarshal(r.Result, &c)
		return true
	})
	if !c.WebReadOnly {
		t.Error("the snapshot does not say the web is read-only")
	}
}

// login signs user in on the web entry and returns the caller its token
// resolves to.
func login(t *testing.T, w *world.World, user, password string) (string, ctlmodule.Caller) {
	t.Helper()
	raw, _ := json.Marshal(api.LoginParams{Account: user, Password: password})
	var last api.Response
	w.CTL.Dispatcher.Dispatch(context.Background(), ctlmodule.Caller{Via: "web"}, "login", api.Request{ID: "1", Op: api.OpIdentityLogin, Params: raw}, func(r api.Response) bool {
		last = r
		return true
	})
	if last.Error != nil {
		t.Fatalf("login %s: %v", user, last.Error)
	}
	var res api.LoginResult
	_ = json.Unmarshal(last.Result, &res)
	c, err := w.CTL.Identity.Bearer(context.Background(), res.Token, "control-service", "web")
	if err != nil {
		t.Fatal(err)
	}
	return res.Token, c
}

// webRequests numbers webCall's requests (a write's plan key is built
// from the request id).
var webRequests atomic.Int64

// webCall runs op for a signed-in web caller with the confirmation its
// definition needs and the contract fingerprint.
func webCall(w *world.World, c ctlmodule.Caller, op api.Op, params, out any) *api.Error {
	raw, _ := json.Marshal(params)
	var last api.Response
	w.CTL.Dispatcher.Dispatch(context.Background(), c, fmt.Sprintf("web-%d", webRequests.Add(1)), api.Request{ID: "1", Op: op, Params: raw, Confirm: w.CTL.Dispatcher.Ops[op].Confirm.Token(op), Contract: w.CTL.Dispatcher.Contract}, func(r api.Response) bool {
		last = r
		return true
	})
	if last.Error == nil && out != nil {
		_ = json.Unmarshal(last.Result, out)
	}
	return last.Error
}

// Sessions: an account lists its own (the current one marked, no token),
// an administrator anyone's; revoking one refuses its token from the next
// request on; another account's session is not the caller's to revoke.
func TestSessions(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	const pw = "a long enough password"
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "bob", Password: pw}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "alice", Password: pw}, nil)
	tok1, b1 := login(t, w, "bob", pw)
	_, b2 := login(t, w, "bob", pw)
	_, a1 := login(t, w, "alice", pw)
	var l api.SessionListResult
	if e := webCall(w, b1, api.OpIdentitySessionList, api.SessionListParams{}, &l); e != nil {
		t.Fatal(e)
	}
	if len(l.Sessions) != 2 {
		t.Fatalf("bob's sessions: %+v", l.Sessions)
	}
	for _, s := range l.Sessions {
		if s.Account != "bob" || s.Via != "web" || s.ID == "" || s.ExpiresAt <= s.CreatedAt || s.Current != (s.ID == b1.Session) {
			t.Errorf("session %+v (current %s)", s, b1.Session)
		}
		if b, _ := json.Marshal(s); strings.Contains(string(b), tok1) {
			t.Error("the list carries a token")
		}
	}
	if e := webCall(w, b1, api.OpIdentitySessionList, api.SessionListParams{Account: "alice"}, nil); e == nil || e.Code != api.CodeDenied {
		t.Fatalf("bob lists alice's sessions: %v", e)
	}
	if e := webCall(w, a1, api.OpIdentitySessionList, api.SessionListParams{Account: "bob"}, &l); e != nil || len(l.Sessions) != 2 {
		t.Fatalf("the admin lists bob's: %v %+v", e, l.Sessions)
	}
	if e := webCall(w, b1, api.OpIdentitySessionRevoke, api.SessionRevokeParams{ID: a1.Session}, nil); e == nil || e.Code != api.CodeDenied {
		t.Fatalf("bob revokes alice's session: %v", e)
	}
	if e := webCall(w, b1, api.OpIdentitySessionRevoke, api.SessionRevokeParams{ID: b2.Session}, nil); e != nil {
		t.Fatal(e)
	}
	if _, err := w.CTL.Identity.Bearer(context.Background(), tok1, "control-service", "web"); err != nil {
		t.Fatalf("the other session went too: %v", err)
	}
	if e := webCall(w, a1, api.OpIdentitySessionRevoke, api.SessionRevokeParams{ID: b1.Session}, nil); e != nil {
		t.Fatal(e)
	}
	if _, err := w.CTL.Identity.Bearer(context.Background(), tok1, "control-service", "web"); ctlmodule.Code(err) != api.CodeDenied {
		t.Fatalf("a revoked token: %v", err)
	}
	if e := webCall(w, a1, api.OpIdentitySessionRevoke, api.SessionRevokeParams{ID: "gone"}, nil); e == nil || e.Code != api.CodeNotFound {
		t.Fatalf("an unknown session: %v", e)
	}
	recs := w.AuthzAudit("alice", api.AuditQuery{Op: "identity.session.", Kind: "intent", Limit: 500})
	n := map[string]int{}
	for _, r := range recs {
		n[r.Op]++
	}
	if n[string(api.OpIdentitySessionList)] < 3 || n[string(api.OpIdentitySessionRevoke)] < 3 {
		t.Fatalf("session ops audited: %v", n)
	}
}

// The revision grows with every change a decision depends on: an
// account, a role assignment, an account's state, a role's rules.
func TestRevisionGrows(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	rev := capabilities(t, w, "alice").AuthzRevision
	w.Must("alice", api.OpIdentityAccountCreate, api.AccountCreateParams{Name: "carol"}, nil)
	var gr api.AccessGrantResult
	for _, step := range []struct {
		op     api.Op
		params any
		out    any
	}{
		{api.OpAccessGrantCreate, api.AccessGrantCreateParams{Account: "carol", Source: port.GrantRole, Role: "member"}, nil},
		{api.OpAccessGrantCreate, api.AccessGrantCreateParams{Account: "carol", Source: port.GrantRole, Role: "admin"}, &gr},
	} {
		w.Must("alice", step.op, step.params, step.out)
		next := capabilities(t, w, "alice").AuthzRevision
		if next <= rev {
			t.Errorf("%s left the revision at %d", step.op, next)
		}
		rev = next
	}
	for _, step := range []struct {
		op     api.Op
		params any
	}{
		{api.OpAccessGrantRevoke, api.AccessGrantRevokeParams{ID: gr.Grant.ID}},
		{api.OpIdentityAccountDisable, api.NameParams{Name: "carol"}},
		{api.OpIdentityAccountEnable, api.NameParams{Name: "carol"}},
		{api.OpIdentityAccountDelete, api.NameParams{Name: "carol"}},
	} {
		w.Must("alice", step.op, step.params, nil)
		next := capabilities(t, w, "alice").AuthzRevision
		if next <= rev {
			t.Errorf("%s left the revision at %d", step.op, next)
		}
		rev = next
	}
}
