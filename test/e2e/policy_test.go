package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

// installPlain creates and installs a plain service as admin.
func installPlain(t *testing.T, w *world.World, name string) {
	t.Helper()
	if err := create(w, "alice", name, nil); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceInstall, api.NameParams{Name: name}, nil)
}

func explain(t *testing.T, w *world.World, as, user, op, res string) api.AccessExplainResult {
	t.Helper()
	var r api.AccessExplainResult
	w.Must(as, api.OpAccessExplain, api.AccessExplainParams{Account: user, Op: op, Resource: res}, &r)
	return r
}

// The permission matrix: who may do what to which service, by which rule.
func TestPolicyMatrix(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Accounts.AddUser("svcuser")
	installPlain(t, w, "web")
	// a privileged (run-as) service
	if err := create(w, "alice", "priv", func(s *api.ServiceSpec) { s.Runtime.Systemd.Run = api.RunIdentity{User: "svcuser", Group: "svcuser"} }); err != nil {
		t.Fatal(err)
	}
	w.Must("alice", api.OpServiceRunAsGrant, api.GrantRunAsParams{Name: "priv", User: "svcuser", Group: "svcuser", Reason: "own uid"}, nil)
	// ops operates plain services through a custom role an administrator
	// created (no role is preset)
	w.Permit("deployer", "service.start", "service.stop", "service.restart", "service.backup", "service.monitor.check")
	grantRole(t, w, "root", "ops", "deployer")

	type row struct {
		user string
		op   api.Op
		name string
		want api.Code // "" = allowed
		rule string
	}
	rows := []row{
		{"alice", api.OpServiceStop, "web", "", "role/admin"},
		{"root", api.OpServiceStop, "web", "", "builtin/root"},
		{"ops", api.OpServiceStop, "web", "", "role/deployer@1"},
		{"ops", api.OpServiceStart, "web", "", "role/deployer@1"},
		{"ops", api.OpServiceRestart, "web", "", "role/deployer@1"},
		{"ops", api.OpServiceUninstall, "web", api.CodeDenied, "builtin/deny"},
		{"ops", api.OpServiceDelete, "web", api.CodeDenied, "builtin/deny"},
		{"ops", api.OpServiceStop, "priv", api.CodeDenied, "builtin/deny"},
		{"bob", api.OpServiceStop, "web", api.CodeDenied, "builtin/deny"},
		{"bob", api.OpServiceStatus, "web", "", "role/member@1"},
		{"bob", api.OpServiceUnit, "web", api.CodeDenied, "builtin/deny"},
	}
	for _, r := range rows {
		ex := explain(t, w, "alice", r.user, string(r.op), r.name)
		if ex.Decision.Allow != (r.want == "") || ex.Decision.Rule != r.rule {
			t.Errorf("%s %s %s: explain %+v", r.user, r.op, r.name, ex.Decision)
		}
		if r.op == api.OpServiceStop || r.op == api.OpServiceStatus || r.op == api.OpServiceUnit {
			var p any = api.NameParams{Name: r.name}
			if err := w.As(r.user, r.op, p, nil); world.Code(err) != r.want {
				t.Errorf("%s %s %s: got %v want %q", r.user, r.op, r.name, err, r.want)
			}
			if r.op == api.OpServiceStop && r.want == "" {
				w.Must("alice", api.OpServiceStart, api.NameParams{Name: r.name}, nil)
			}
		}
	}

	// A plain-only rule never reaches a privileged service; a rule
	// without plain_only does.
	w.Permit("bob", "service.stop")
	if err := w.As("bob", api.OpServiceStop, api.NameParams{Name: "web"}, nil); err != nil {
		t.Fatalf("granted stop: %v", err)
	}
	if err := w.As("bob", api.OpServiceStop, api.NameParams{Name: "priv"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("plain-only rule reached privileged service: %v", err)
	}
	// an edit takes effect on the next request
	w.Must("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "bob", ExpectVersion: 1, Rules: []api.RoleRule{}}, nil)
	w.Must("alice", api.OpServiceStart, api.NameParams{Name: "web"}, nil)
	if err := w.As("bob", api.OpServiceStop, api.NameParams{Name: "web"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("removed rule still works: %v", err)
	}
	w.Must("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "bob", ExpectVersion: 2, Rules: []api.RoleRule{
		{Effect: "allow", Ops: []string{"service.stop"}, When: []api.Cond{condEq("resource.name", "priv")}, Fields: api.AllFields()}}}, nil)
	if ex := explain(t, w, "alice", "bob", "service.stop", "priv"); !ex.Decision.Allow || ex.Decision.Rule != "role/bob@3" {
		t.Fatalf("rule without plain_only: %+v", ex)
	}
	if ex := explain(t, w, "alice", "bob", "service.stop", "web"); ex.Decision.Allow {
		t.Fatalf("name-scoped rule matched another service: %+v", ex)
	}
}

func TestPolicyRuleValidation(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Must("alice", api.OpAccessRoleCreate, api.AccessRoleParams{Name: "bob"}, nil)
	edit := func(as, role string, rules ...api.RoleRule) error {
		return w.As(as, api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: role, ExpectVersion: 1, Rules: rules}, nil)
	}
	for _, ops := range [][]string{{"identity.whoami"}, {"reconcile.correct"}, {"*"}, {"user.*"}} {
		if err := edit("alice", "bob", api.RoleRule{Effect: "allow", Ops: ops, Fields: api.AllFields()}); world.Code(err) != api.CodeInvalid {
			t.Errorf("rule %v: %v", ops, err)
		}
	}
	// ModeAuthorized operations, including ExplicitOnly ones, may enter a custom role by exact name
	if err := edit("alice", "bob", api.RoleRule{Effect: "allow", Ops: []string{"host_user.create", "access.role.edit", "service.run_as.grant"}, Fields: api.AllFields()}); err != nil {
		t.Errorf("delegable admin operations: %v", err)
	}
	// a public read may carry a condition
	if err := w.As("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "bob", ExpectVersion: 2, Rules: []api.RoleRule{
		{Effect: "allow", Ops: []string{"service.stop", "service.list"}, When: []api.Cond{condEq("resource.plain", "true")}, Fields: api.AllFields()}}}, nil); err != nil {
		t.Errorf("public read with a condition: %v", err)
	}
	if err := edit("alice", "nosuchrole", api.RoleRule{Effect: "allow", Ops: []string{"service.stop"}, Fields: api.AllFields()}); world.Code(err) != api.CodeNotFound {
		t.Errorf("rules for a missing role: %v", err)
	}
	if err := edit("bob", "bob", api.RoleRule{Effect: "allow", Ops: []string{"service.stop"}, Fields: api.AllFields()}); world.Code(err) != api.CodeDenied {
		t.Errorf("non-admin edited: %v", err)
	}
	// explaining someone else's decisions requires admin
	if err := w.As("bob", api.OpAccessExplain, api.AccessExplainParams{Account: "ops", Op: "service.stop"}, nil); world.Code(err) != api.CodeDenied {
		t.Errorf("bob explained ops: %v", err)
	}
	ex := explain(t, w, "bob", "", "service.create", "x")
	if ex.Decision.Allow || ex.Account != "bob" || len(ex.Trace) == 0 {
		t.Errorf("self explain: %+v", ex)
	}
	var pol api.AccessResult
	w.Must("alice", api.OpAccessShow, api.Empty{}, &pol)
	// no custom role is preset: only the built-in ones and bob's own
	if len(pol.Roles) != 3 || pol.Roles[1].Version != 1 || pol.Roles[2].Name != "bob" || pol.Roles[2].Version != 3 {
		t.Errorf("roles %+v", pol.Roles)
	}
}

// Rules cover new services by kind and the proposed facts: a
// create that would make a service privileged is not covered.
func TestRuleCoversProposedService(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.create", "service.install")
	w.Must("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "bob", ExpectVersion: 1, Rules: []api.RoleRule{
		{Effect: "allow", Ops: []string{"service.create", "service.install"}, When: []api.Cond{condEq("resource.home", "services"), condEq("resource.plain", "true")}, Fields: api.AllFields()}}}, nil)
	if err := create(w, "bob", "mine", nil); err != nil {
		t.Fatalf("permitted create: %v", err)
	}
	if err := create(w, "bob", "ws", func(s *api.ServiceSpec) {
		s.Home = "lab"
		s.Runtime.Systemd.Exec.Argv = []string{"/aircreach/lab/ws/run"}
	}); world.Code(err) != api.CodeDenied {
		t.Fatalf("create outside the permitted kinds: %v", err)
	}
	if err := create(w, "bob", "relaxed", func(s *api.ServiceSpec) { s.Runtime.Systemd.Unit.Hardening = "relaxed" }); world.Code(err) != api.CodeDenied {
		t.Fatalf("create outside the permitted kinds: %v", err)
	}
}

// The audit names the rule that decided.
func TestAuditRecordsRule(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	_ = w.As("bob", api.OpHostUserCreate, api.UserCreateParams{Name: "carol", Kind: "human"}, nil)
	// the control plane decides, so its audit holds the refusal
	recs := w.CTLAudit()
	found := false
	for _, r := range recs {
		if r.Op == string(api.OpHostUserCreate) && r.Decision == "deny" && r.Rule == "builtin/deny" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no deny record with rule: %+v", recs)
	}
}
