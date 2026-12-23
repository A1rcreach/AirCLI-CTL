package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func condEq(ref, val string) api.Cond {
	v := val
	return api.Cond{Eq: &api.Cmp{Left: api.Expr{Ref: ref}, Right: api.Expr{Str: &v}}}
}

func grantRole(t *testing.T, w *world.World, as, account, role string) string {
	t.Helper()
	var r api.AccessGrantResult
	w.Must(as, api.OpAccessGrantCreate, api.AccessGrantCreateParams{Account: account, Source: "role", Role: role}, &r)
	return r.Grant.ID
}

func findRoleGrantID(t *testing.T, w *world.World, as, account, role string) string {
	t.Helper()
	var list api.AccessGrantListResult
	w.Must(as, api.OpAccessGrantList, api.AccessGrantListParams{Account: account}, &list)
	for _, g := range list.Grants {
		if g.Source == "role" && g.Role == role {
			return g.ID
		}
	}
	t.Fatalf("account %s has no role grant %s", account, role)
	return ""
}

func revokeRole(t *testing.T, w *world.World, as, account, role string) {
	t.Helper()
	id := findRoleGrantID(t, w, as, account, role)
	w.Must(as, api.OpAccessGrantRevoke, api.AccessGrantRevokeParams{ID: id}, nil)
}

func rolesOf(t *testing.T, w *world.World, name string) []string {
	t.Helper()
	var as []api.AccountInfo
	w.Must("alice", api.OpIdentityAccountList, api.Empty{}, &as)
	for _, a := range as {
		if a.Name == name {
			return a.Roles
		}
	}
	t.Fatalf("no account %s", name)
	return nil
}

// TestRoleUnionOfAssignments: an account holds any number of roles and
// the union of their rules applies; removing a role takes its
// rules away on the next request; a role still held is not
// deleted.
func TestRoleUnionOfAssignments(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	installPlain(t, w, "web")
	w.Permit("stopper", "service.stop")
	w.Permit("restarter", "service.restart")
	allowed := func(op api.Op) bool {
		t.Helper()
		err := w.As("ops", op, api.NameParams{Name: "web"}, nil)
		if err != nil && world.Code(err) != api.CodeDenied {
			t.Fatalf("%s: %v", op, err)
		}
		return err == nil
	}
	stopperGrantID := grantRole(t, w, "root", "ops", "stopper")
	grantRole(t, w, "root", "ops", "restarter")
	if got := rolesOf(t, w, "ops"); !slices.Equal(got, []string{"member", "restarter", "stopper"}) {
		t.Fatalf("roles %v", got)
	}
	if !allowed(api.OpServiceRestart) || !allowed(api.OpServiceStop) {
		t.Fatal("the union of two roles does not apply")
	}
	w.Must("alice", api.OpServiceStart, api.NameParams{Name: "web"}, nil)
	if allowed(api.OpServiceUninstall) {
		t.Fatal("a permission no role holds applied")
	}
	if err := w.As("root", api.OpAccessGrantCreate, api.AccessGrantCreateParams{Account: "ops", Source: "role", Role: "stopper"}, nil); world.Code(err) != api.CodeConflict {
		t.Errorf("second add: %v", err)
	}
	if err := w.As("root", api.OpAccessGrantCreate, api.AccessGrantCreateParams{Account: "ops", Source: "role", Role: "ghost"}, nil); world.Code(err) != api.CodeNotFound {
		t.Errorf("unknown role: %v", err)
	}
	if err := w.As("alice", api.OpAccessRoleDelete, api.NameParams{Name: "stopper"}, nil); world.Code(err) != api.CodeConflict {
		t.Errorf("deleted a role still held: %v", err)
	}
	w.Must("root", api.OpAccessGrantRevoke, api.AccessGrantRevokeParams{ID: stopperGrantID}, nil)
	if allowed(api.OpServiceStop) || !allowed(api.OpServiceRestart) {
		t.Fatal("the removed role still applies, or the other one stopped")
	}
	if err := w.As("root", api.OpAccessGrantRevoke, api.AccessGrantRevokeParams{ID: stopperGrantID}, nil); world.Code(err) != api.CodeNotFound {
		t.Errorf("revoke of a grant not held: %v", err)
	}
	w.Must("alice", api.OpAccessRoleDelete, api.NameParams{Name: "stopper"}, nil)
	if err := w.As("bob", api.OpAccessGrantCreate, api.AccessGrantCreateParams{Account: "bob", Source: "role", Role: "admin"}, nil); world.Code(err) != api.CodeDenied {
		t.Errorf("an account of the member role assigned itself admin: %v", err)
	}
}

// TestNoRoleOnlySelf: an account holding no role reaches only what acts
// on itself (class self) and its own resources; role reads and
// service operations need a role.
func TestNoRoleOnlySelf(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	installPlain(t, w, "web")
	w.Accounts.AddUser("nora")
	w.Account("nora", "", "nora")
	var who api.WhoamiResult
	w.Must("nora", api.OpIdentityWhoami, api.Empty{}, &who)
	if who.Account != "nora" || len(who.Roles) != 0 {
		t.Fatalf("whoami %+v", who)
	}
	w.Must("nora", api.OpNotifyCount, api.Empty{}, nil)
	for _, op := range []api.Op{api.OpServiceStatus, api.OpServiceStop} {
		if err := w.As("nora", op, api.NameParams{Name: "web"}, nil); world.Code(err) != api.CodeDenied {
			t.Errorf("%s without a role: %v", op, err)
		}
	}
	if err := w.As("nora", api.OpSystemHealth, api.Empty{}, nil); world.Code(err) != api.CodeDenied {
		t.Errorf("a public read without a role: %v", err)
	}
	ex := explain(t, w, "nora", "", "service.status", "web")
	if ex.Decision.Allow || ex.Decision.Rule != "builtin/deny" || ex.Decision.ReasonCode != "no-role" {
		t.Errorf("explain %+v", ex.Decision)
	}
	if ex := explain(t, w, "nora", "", "identity.session.list", "nora"); !ex.Decision.Allow || ex.Decision.Rule != "builtin/owner" {
		t.Errorf("own resource: %+v", ex.Decision)
	}
	if ex := explain(t, w, "nora", "", "sshkey.list", "nora"); ex.Decision.Allow || ex.Decision.Rule != "builtin/deny" || ex.Decision.ReasonCode != "no-role" {
		t.Errorf("sshkey.list without grant must deny: %+v", ex.Decision)
	}
}

// A self operation acts on the calling account and is never part of a
// role: the policy module refuses to permit one.
func TestSelfOpNeverPermitted(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	_ = w.As("alice", api.OpAccessRoleCreate, api.AccessRoleParams{Name: "r"}, nil)
	for _, op := range []string{"identity.whoami", "notify.list", "access.check", "identity.totp.begin"} {
		err := w.As("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "r", ExpectVersion: 1, Rules: []api.RoleRule{{Effect: "allow", Ops: []string{op}, Fields: api.AllFields()}}}, nil)
		if world.Code(err) != api.CodeInvalid {
			t.Errorf("%s: %v", op, err)
		}
	}
}

// TestAdminImmutable: the built-in admin role is locked: it cannot be
// created over, deleted or given rules (AIR-INVALID), even by root.
func TestAdminImmutable(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	for _, as := range []string{"root", "alice"} {
		if err := w.As(as, api.OpAccessRoleCreate, api.AccessRoleParams{Name: "admin", Note: "changed"}, nil); world.Code(err) != api.CodeInvalid {
			t.Errorf("%s changed admin: %v", as, err)
		}
		if err := w.As(as, api.OpAccessRoleDelete, api.NameParams{Name: "admin"}, nil); world.Code(err) != api.CodeInvalid {
			t.Errorf("%s deleted admin: %v", as, err)
		}
		if err := w.As(as, api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "admin", ExpectVersion: 1, Rules: []api.RoleRule{{Effect: "allow", Ops: []string{"service.stop"}, Fields: api.AllFields()}}}, nil); world.Code(err) != api.CodeInvalid {
			t.Errorf("%s added a rule to admin: %v", as, err)
		}
		if err := w.As(as, api.OpAccessRoleRollback, api.AccessRoleRollbackParams{Name: "admin", To: 1, ExpectVersion: 2}, nil); world.Code(err) != api.CodeInvalid {
			t.Errorf("%s rolled admin back: %v", as, err)
		}
	}
	var pol api.AccessResult
	w.Must("alice", api.OpAccessShow, api.Empty{}, &pol)
	if pol.Roles[0].Name != "admin" || !pol.Roles[0].Builtin || pol.Roles[1].Name != "member" || !pol.Roles[1].Builtin {
		t.Errorf("built-in roles %+v", pol.Roles)
	}
}
