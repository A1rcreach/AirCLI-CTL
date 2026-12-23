package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/apiclient"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

func TestClientActingRefusedOnCTLSocket(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	c, err := apiclient.Dial(w.CTLSock())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = c.CallAs(apiclient.Envelope{Acting: &api.Acting{Account: "alice", Control: &api.Control{Allow: true}}}, api.OpIdentityWhoami, api.Empty{}, nil)
	if err == nil {
		t.Fatal("client Acting was accepted")
	}
}

func TestCapabilityViewUnmanagedAndDisabledSudo(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var bob api.UserInfo
	w.Must("alice", api.OpHostUserShow, api.NameParams{Name: "bob"}, &bob)
	if !bob.Manageable || bob.Kind != "human" {
		t.Fatalf("unmanaged login user %+v", bob)
	}
	w.Must("alice", api.OpHostUserCreate, api.UserCreateParams{Name: "carol", Kind: "human"}, nil)
	w.Must("alice", api.OpHostUserDisable, api.NameParams{Name: "carol"}, nil)
	var carol api.UserInfo
	w.Must("alice", api.OpHostUserShow, api.NameParams{Name: "carol"}, &carol)
	if !carol.Disabled || carol.CanSudo {
		t.Fatalf("disabled user %+v", carol)
	}
	err := w.As("alice", api.OpHostUserSudoGrant, api.NameParams{Name: "carol"}, nil)
	if world.Code(err) != api.CodeInvalid {
		t.Fatalf("sudo on disabled user: %v", err)
	}
	var ae *api.Error
	if !errors.As(err, &ae) || ae.Text.Key != "err.detail.identity.user_disabled_cannot_get_sudo" {
		t.Fatalf("sudo on disabled user: %v", err)
	}
}

func TestMemberHostUserShowIsPublic(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Must("alice", api.OpSSHKeyAdd, api.SSHKeyAddParams{User: "bob", PublicKey: keyA, Name: "laptop"}, nil)
	var u api.UserInfo
	w.Must("bob", api.OpHostUserShow, api.NameParams{Name: "bob"}, &u)
	if u.Name != "bob" {
		t.Fatalf("%+v", u)
	}
	if !u.Manageable || u.Kind != "human" {
		t.Fatalf("member public capability fields %+v", u)
	}
	if len(u.Keys) != 0 {
		t.Fatalf("member saw keys %+v", u.Keys)
	}
}

func TestAccessCheckNodeIDUsesAskedNode(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	var local api.AccessCheckResult
	w.Must("alice", api.OpAccessCheck, api.AccessCheckParams{Items: []api.AccessCheckItem{
		{Op: string(api.OpHostUserShow), Resource: "bob"},
	}}, &local)
	var named api.AccessCheckResult
	w.Must("alice", api.OpAccessCheck, api.AccessCheckParams{Items: []api.AccessCheckItem{
		{Op: string(api.OpHostUserShow), Resource: "bob", NodeID: "local"},
	}}, &named)
	if len(local.Results) != 1 || len(named.Results) != 1 || local.Results[0].Allow != named.Results[0].Allow {
		t.Fatalf("local %+v named %+v", local.Results, named.Results)
	}
	var ex api.AccessExplainResult
	w.Must("alice", api.OpAccessExplain, api.AccessExplainParams{Op: string(api.OpHostUserShow), Resource: "bob", NodeID: "local"}, &ex)
	if ex.Decision.Allow != named.Results[0].Allow {
		t.Fatalf("explain %+v check %+v", ex.Decision, named.Results[0])
	}
}

func TestReconcileNamedHiddenMatchesMissingAcrossExecCheckExplain(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := create(w, "alice", "pub-svc", nil); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "alice", "secret-svc", nil); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "alice", "uninstalled-svc", nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "pub-svc"}, nil)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "secret-svc"}, nil)

	w.Account("ops-pub", "", "")
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{
		Account: "ops-pub",
		Source:  port.GrantDirect,
		Rules: []api.RoleRule{
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpReconcilePlan), string(api.OpReconcileStatus)}, Fields: api.AllFields()},
			{Effect: string(dpol.EffectAllow), Ops: []string{string(api.OpServiceShow)}, When: []api.Cond{condEq("resource.name", "pub-svc")}, Fields: api.AllFields()},
		},
	}, nil)
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "ops-pub", Password: "a-very-long-password-11"}, nil)
	_, pubCaller := login(t, w, "ops-pub", "a-very-long-password-11")

	w.Account("no-reconcile", "", "")
	w.Must("root", api.OpIdentityPasswd, api.PasswdParams{Account: "no-reconcile", Password: "a-very-long-password-22"}, nil)
	_, noRecCaller := login(t, w, "no-reconcile", "a-very-long-password-22")

	// Unauthorized callers get Denied for both existing and nonexistent services (no existence oracle).
	for _, svcName := range []string{"secret-svc", "nope"} {
		if err := webCall(w, noRecCaller, api.OpReconcilePlan, api.ReconcilePlanParams{Services: []string{svcName}}, nil); err == nil || err.Code != api.CodeDenied {
			t.Fatalf("no-reconcile plan %s: want AIR-DENIED, got %v", svcName, err)
		}
		if err := webCall(w, noRecCaller, api.OpReconcileStatus, api.ReconcilePlanParams{Services: []string{svcName}}, nil); err == nil || err.Code != api.CodeDenied {
			t.Fatalf("no-reconcile status %s: want AIR-DENIED, got %v", svcName, err)
		}
	}

	// Authorized callers who cannot show a service get identical NotFound on exec, check, and explain
	// (including for uninstalled-svc, preventing Conflict oracle).
	for _, tc := range []struct {
		op      api.Op
		wantKey string
		names   []string
	}{
		{api.OpReconcilePlan, "err.detail.identity.missing", []string{"secret-svc", "uninstalled-svc", "nope"}},
		{api.OpReconcileStatus, "err.detail.service.service_drift_state_reconciled_yet", []string{"secret-svc", "nope"}},
	} {
		for _, svcName := range tc.names {
			params := api.ReconcilePlanParams{Services: []string{svcName}}
			raw, _ := json.Marshal(params)
			if err := webCall(w, pubCaller, tc.op, params, nil); err == nil || err.Code != api.CodeNotFound || err.Text.Key != tc.wantKey {
				t.Fatalf("exec %s %s: want %s, got %v", tc.op, svcName, tc.wantKey, err)
			}
			if err := webCall(w, pubCaller, api.OpAccessCheck, api.AccessCheckParams{Items: []api.AccessCheckItem{{Op: string(tc.op), Params: raw}}}, nil); err == nil || err.Code != api.CodeNotFound || err.Text.Key != tc.wantKey {
				t.Fatalf("check %s %s: want %s, got %v", tc.op, svcName, tc.wantKey, err)
			}
			if err := webCall(w, pubCaller, api.OpAccessExplain, api.AccessExplainParams{Op: string(tc.op), Params: raw}, nil); err == nil || err.Code != api.CodeNotFound || err.Text.Key != tc.wantKey {
				t.Fatalf("explain %s %s: want %s, got %v", tc.op, svcName, tc.wantKey, err)
			}
		}
	}

	// Admin who can see uninstalled-svc gets Allowed on check and Conflict on execution.
	uninstRaw, _ := json.Marshal(api.ReconcilePlanParams{Services: []string{"uninstalled-svc"}})
	var chk api.AccessCheckResult
	w.Must("alice", api.OpAccessCheck, api.AccessCheckParams{Items: []api.AccessCheckItem{{Op: string(api.OpReconcilePlan), Params: uninstRaw}}}, &chk)
	if len(chk.Results) != 1 || !chk.Results[0].Allow {
		t.Fatalf("admin check uninstalled-svc: %+v", chk)
	}
	if err := w.As("alice", api.OpReconcilePlan, api.ReconcilePlanParams{Services: []string{"uninstalled-svc"}}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("admin exec uninstalled-svc: want Conflict, got %v", err)
	}

	// Unnamed plan/status still answer collection-open on access.check.
	var colChk api.AccessCheckResult
	if err := webCall(w, pubCaller, api.OpAccessCheck, api.AccessCheckParams{Items: []api.AccessCheckItem{
		{Op: string(api.OpReconcilePlan)},
		{Op: string(api.OpReconcileStatus)},
	}}, &colChk); err != nil {
		t.Fatalf("unnamed check: %v", err)
	}
	if len(colChk.Results) != 2 || !colChk.Results[0].Allow || !colChk.Results[1].Allow {
		t.Fatalf("unnamed collection check must allow: %+v", colChk)
	}
}

func TestReconcilePlanServiceAddedAfterDescribeSuppressesID(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	if err := create(w, "alice", "pub-svc", nil); err != nil {
		t.Fatal(err)
	}
	if err := create(w, "alice", "late-svc", nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "pub-svc"}, nil)
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: "late-svc"}, nil)

	def := w.CTL.Dispatcher.Ops[api.OpReconcilePlan]
	call := &module.Call{
		Ctx:    context.Background(),
		Caller: module.Caller{User: "alice", Via: "cli"},
		Params: &api.ReconcilePlanParams{},
		Grant: module.Grant{
			Decision: module.Decision{Allow: true},
			// Simulate describe only seeing pub-svc before late-svc appeared.
			Hub: module.HubDecision{Apply: true, Show: map[string]bool{"pub-svc": true}},
		},
	}
	out, err := def.Handler(call)
	if err != nil {
		t.Fatal(err)
	}
	pr := out.(api.PlanResult)
	if pr.ID != "" || pr.ExpiresAt != 0 {
		t.Fatalf("service absent from Hub.Show must suppress plan ID: %+v", pr)
	}
	if len(pr.Services) != 2 {
		t.Fatalf("handler must still return full snapshot so Hub filtering clears Digest: %+v", pr)
	}
}
