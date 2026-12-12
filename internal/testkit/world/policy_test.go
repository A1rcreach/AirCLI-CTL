package world

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// installPlain creates and installs a plain service as admin.
func installPlain(t *testing.T, w *World, name string) {
	t.Helper()
	if err := create(w, "alice", name, nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: name}, nil)
}

func explain(t *testing.T, w *World, as, user, op, res string) api.PolicyExplainResult {
	t.Helper()
	var r api.PolicyExplainResult
	w.Must(as, api.OpPolicyExplain, api.PolicyExplainParams{Subject: user, Op: op, Resource: res}, &r)
	return r
}

// The permission matrix: who may do what to which service, by which rule.
func TestPolicyMatrix(t *testing.T) {
	w := New(t)
	w.Accounts.AddUser("svcuser")
	installPlain(t, w, "web")
	// a privileged (run-as) service
	if err := create(w, "alice", "priv", func(s *api.ServiceSpec) { s.Run = api.RunIdentity{User: "svcuser", Group: "svcuser"} }); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceRunAsApprove, api.ApproveRunAsParams{Name: "priv", User: "svcuser", Group: "svcuser", Reason: "own uid"}, nil)
	// ops operates plain services through a custom role an administrator
	// created (no role is preset)
	w.Grant("deployer", "service.start", "service.stop", "service.restart", "service.backup", "monitor.check")
	w.Must("root", api.OpIdentityAccountSetRole, api.AccountRoleParams{Name: "ops", Role: "deployer"}, nil)

	type row struct {
		user string
		op   api.Op
		name string
		want api.Code // "" = allowed
		rule string
	}
	rows := []row{
		{"alice", api.OpServiceStop, "web", "", "builtin:admin"},
		{"root", api.OpServiceStop, "web", "", "builtin:admin"},
		{"ops", api.OpServiceStop, "web", "", "permission:1"},
		{"ops", api.OpServiceStart, "web", "", "permission:1"},
		{"ops", api.OpServiceRestart, "web", "", "permission:1"},
		{"ops", api.OpServiceUninstall, "web", api.CodeDenied, "default-deny"},
		{"ops", api.OpServiceDelete, "web", api.CodeDenied, "default-deny"},
		{"ops", api.OpServiceStop, "priv", api.CodeDenied, "default-deny"},
		{"bob", api.OpServiceStop, "web", api.CodeDenied, "default-deny"},
		{"bob", api.OpServiceStatus, "web", "", "builtin:public-read"},
		{"bob", api.OpServiceUnit, "web", api.CodeDenied, "default-deny"},
		{"bob", api.OpReconcileCorrect, "web", api.CodeDenied, "default-deny"},
		{"alice", api.OpReconcileCorrect, "web", api.CodeDenied, "default-deny"},
	}
	for _, r := range rows {
		ex := explain(t, w, "alice", r.user, string(r.op), r.name)
		if ex.Decision.Allow != (r.want == "") || ex.Decision.Rule != r.rule {
			t.Errorf("%s %s %s: explain %+v", r.user, r.op, r.name, ex.Decision)
		}
		if r.op == api.OpServiceStop || r.op == api.OpServiceStatus || r.op == api.OpReconcileCorrect || r.op == api.OpServiceUnit {
			var p any = api.NameParams{Name: r.name}
			if r.op == api.OpReconcileCorrect {
				p = api.ReconcileCorrectParams{Name: r.name, Actions: []string{"start"}}
			}
			if err := w.As(r.user, r.op, p, nil); Code(err) != r.want {
				t.Errorf("%s %s %s: got %v want %q", r.user, r.op, r.name, err, r.want)
			}
			if r.op == api.OpServiceStop && r.want == "" {
				w.Must("alice", api.OpServiceStart, api.NameParams{Name: r.name}, nil)
			}
		}
	}

	// A plain-only grant never reaches a privileged service; an
	// allow_privileged grant does.
	id := w.Grant("bob", "service.stop")
	if err := w.As("bob", api.OpServiceStop, api.NameParams{Name: "web"}, nil); err != nil {
		t.Fatalf("granted stop: %v", err)
	}
	if err := w.As("bob", api.OpServiceStop, api.NameParams{Name: "priv"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("plain-only grant reached privileged service: %v", err)
	}
	w.Must("alice", api.OpPolicyRevoke, api.PolicyRevokeParams{ID: id}, nil)
	w.Must("alice", api.OpServiceStart, api.NameParams{Name: "web"}, nil)
	if err := w.As("bob", api.OpServiceStop, api.NameParams{Name: "web"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("revoked grant still works: %v", err)
	}
	var pr api.PolicyGrantResult
	w.Must("alice", api.OpPolicyGrant, api.PolicyGrantParams{Role: "bob", Ops: []string{"service.stop"},
		Services: []string{"priv"}, AllowPrivileged: true}, &pr)
	if ex := explain(t, w, "alice", "bob", "service.stop", "priv"); !ex.Decision.Allow {
		t.Fatalf("allow_privileged grant: %+v", ex)
	}
	if ex := explain(t, w, "alice", "bob", "service.stop", "web"); ex.Decision.Allow {
		t.Fatalf("name-scoped grant matched another service: %+v", ex)
	}
}

func TestPolicyGrantValidation(t *testing.T) {
	w := New(t)
	w.Must("alice", api.OpPolicyRoleCreate, api.PolicyRoleParams{Name: "bob"}, nil)
	for _, ops := range [][]string{{"user.create"}, {"policy.grant"}, {"reconcile.correct"}, {"service.run_as.approve"}, {"*"}} {
		if err := w.As("alice", api.OpPolicyGrant, api.PolicyGrantParams{Role: "bob", Ops: ops}, nil); Code(err) != api.CodeInvalid {
			t.Errorf("grant %v: %v", ops, err)
		}
	}
	for _, role := range []string{"nosuchrole", "admin", "member"} {
		if err := w.As("alice", api.OpPolicyGrant, api.PolicyGrantParams{Role: role, Ops: []string{"service.stop"}}, nil); Code(err) == "" {
			t.Errorf("permission for role %s accepted", role)
		}
	}
	if err := w.As("bob", api.OpPolicyGrant, api.PolicyGrantParams{Role: "bob", Ops: []string{"service.stop"}}, nil); Code(err) != api.CodeDenied {
		t.Errorf("non-admin granted: %v", err)
	}
	// explaining someone else's decisions requires admin
	if err := w.As("bob", api.OpPolicyExplain, api.PolicyExplainParams{Subject: "ops", Op: "service.stop"}, nil); Code(err) != api.CodeDenied {
		t.Errorf("bob explained ops: %v", err)
	}
	ex := explain(t, w, "bob", "", "service.create", "x")
	if ex.Decision.Allow || ex.Subject != "bob" || len(ex.Trace) == 0 {
		t.Errorf("self explain: %+v", ex)
	}
	var pol api.PolicyResult
	w.Must("alice", api.OpPolicyShow, api.Empty{}, &pol)
	// no custom role is preset: only the built-in ones and bob's own
	if len(pol.Permissions) != 0 || len(pol.Roles) != 3 {
		t.Errorf("roles and permissions: %+v %+v", pol.Roles, pol.Permissions)
	}
}

// Permissions cover new services by kind and the proposed facts: a
// create that would make a service privileged is not covered.
func TestGrantCoversProposedService(t *testing.T) {
	w := New(t)
	w.Grant("bob", "service.create", "service.install")
	var pol api.PolicyResult
	w.Must("alice", api.OpPolicyShow, api.Empty{}, &pol)
	w.Must("alice", api.OpPolicyRevoke, api.PolicyRevokeParams{ID: pol.Permissions[len(pol.Permissions)-1].ID}, nil)
	w.Must("alice", api.OpPolicyGrant, api.PolicyGrantParams{Role: "bob", Ops: []string{"service.create", "service.install"}, Kinds: []string{"server"}}, nil)
	if err := create(w, "bob", "mine", nil); err != nil {
		t.Fatalf("granted create: %v", err)
	}
	if err := create(w, "bob", "ws", func(s *api.ServiceSpec) {
		s.Kind = "workspace"
		s.Exec.Argv = []string{"/aircreach/workspace/ws/run"}
	}); Code(err) != api.CodeDenied {
		t.Fatalf("create outside granted kinds: %v", err)
	}
	if err := create(w, "bob", "relaxed", func(s *api.ServiceSpec) { s.Unit.Hardening = "relaxed" }); Code(err) != api.CodeDenied {
		t.Fatalf("create outside granted kinds: %v", err)
	}
}

// The audit names the rule that decided.
func TestAuditRecordsRule(t *testing.T) {
	w := New(t)
	_ = w.As("bob", api.OpUserCreate, api.UserCreateParams{Name: "carol", Kind: "human"}, nil)
	// the control plane decides, so its audit holds the refusal
	recs := w.CTLAudit()
	found := false
	for _, r := range recs {
		if r.Op == string(api.OpUserCreate) && r.Decision == "deny" && r.Rule == "default-deny" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no deny record with rule: %+v", recs)
	}
}
