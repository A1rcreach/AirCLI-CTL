package world

import (
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func roleShow(t *testing.T, w *World, name string) api.PolicyRoleResult {
	t.Helper()
	var r api.PolicyRoleResult
	w.Must("alice", api.OpPolicyRoleShow, api.NameParams{Name: name}, &r)
	return r
}

// An edit names the version it changes: a stale one is refused
// (AIR-CONFLICT) and publishes nothing.
func TestEditStaleVersionConflict(t *testing.T) {
	w := New(t)
	rules := []api.RoleRule{{Ops: []string{"service.stop"}}}
	w.Must("alice", api.OpPolicyRoleCreate, api.PolicyRoleParams{Name: "ops", Rules: rules}, nil)
	var v api.PolicyRoleVersionResult
	w.Must("alice", api.OpPolicyRoleEdit, api.PolicyRoleEditParams{Name: "ops", ExpectVersion: 1, Rules: append(rules, api.RoleRule{Ops: []string{"service.start"}})}, &v)
	if v.Version != 2 {
		t.Fatalf("edit published %+v", v)
	}
	if err := w.As("alice", api.OpPolicyRoleEdit, api.PolicyRoleEditParams{Name: "ops", ExpectVersion: 1, Rules: rules}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("stale edit: %v", err)
	}
	if err := w.As("alice", api.OpPolicyRoleEdit, api.PolicyRoleEditParams{Name: "ops", Rules: rules}, nil); Code(err) != api.CodeInvalid {
		t.Fatalf("edit without expect_version: %v", err)
	}
	if r := roleShow(t, w, "ops"); r.Role.Version != 2 || r.Current == nil || len(r.Current.Rules) != 2 || r.Current.Source != "edit" || r.Current.Digest != v.Digest {
		t.Fatalf("after a refused edit: %+v", r)
	}
}

// Reset publishes the factory template of user as a new version (the
// old versions stay); it applies to user only.
func TestResetPublishesFactoryAsNewVersion(t *testing.T) {
	w := New(t)
	factory := roleShow(t, w, "user").Current
	if factory.Version != 1 || factory.Source != "factory" || factory.Digest != factory.FactoryDigest {
		t.Fatalf("fresh user %+v", factory)
	}
	w.Must("alice", api.OpPolicyRoleEdit, api.PolicyRoleEditParams{Name: "user", ExpectVersion: 1, Rules: []api.RoleRule{{Ops: []string{"user.list"}}}}, nil)
	if err := w.As("bob", api.OpServiceList, api.Empty{}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("a public read the edited user role no longer lists: %v", err)
	}
	if err := w.As("alice", api.OpPolicyRoleReset, api.PolicyRoleResetParams{Name: "ops", ExpectVersion: 1}, nil); Code(err) != api.CodeInvalid {
		t.Fatalf("reset of a role without a factory template: %v", err)
	}
	var v api.PolicyRoleVersionResult
	w.Must("alice", api.OpPolicyRoleReset, api.PolicyRoleResetParams{Name: "user", ExpectVersion: 2}, &v)
	cur := roleShow(t, w, "user").Current
	if v.Version != 3 || cur.Version != 3 || cur.Source != "reset" || cur.Digest != factory.Digest {
		t.Fatalf("reset %+v current %+v", v, cur)
	}
	w.Must("bob", api.OpServiceList, api.Empty{}, nil)
	var h api.PolicyRoleHistoryResult
	w.Must("alice", api.OpPolicyRoleHistory, api.NameParams{Name: "user"}, &h)
	if len(h.Versions) != 3 || h.Versions[0].Source != "factory" || h.Versions[1].Source != "edit" || h.Versions[2].Source != "reset" {
		t.Fatalf("history %+v", h.Versions)
	}
}

// Rollback publishes a copy of an earlier version as the next version:
// the pointer moves forward, history is never rewritten.
func TestRollbackMovesPointer(t *testing.T) {
	w := New(t)
	installPlain(t, w, "web")
	w.Permit("bob", "service.stop")
	w.Must("alice", api.OpPolicyRoleEdit, api.PolicyRoleEditParams{Name: "bob", ExpectVersion: 1, Rules: []api.RoleRule{}}, nil)
	if err := w.As("bob", api.OpServiceStop, api.NameParams{Name: "web"}, nil); Code(err) != api.CodeDenied {
		t.Fatalf("version 2 still stops: %v", err)
	}
	for _, p := range []api.PolicyRoleRollbackParams{{Name: "bob", To: 1, ExpectVersion: 1}, {Name: "bob", To: 9, ExpectVersion: 2}, {Name: "bob", To: 2, ExpectVersion: 2}} {
		if err := w.As("alice", api.OpPolicyRoleRollback, p, nil); Code(err) == "" {
			t.Errorf("rollback %+v accepted", p)
		}
	}
	var v api.PolicyRoleVersionResult
	w.Must("alice", api.OpPolicyRoleRollback, api.PolicyRoleRollbackParams{Name: "bob", To: 1, ExpectVersion: 2}, &v)
	cur := roleShow(t, w, "bob").Current
	var h api.PolicyRoleHistoryResult
	w.Must("alice", api.OpPolicyRoleHistory, api.NameParams{Name: "bob"}, &h)
	if v.Version != 3 || cur.Source != "rollback" || cur.Digest != h.Versions[0].Digest || len(h.Versions) != 3 {
		t.Fatalf("rollback %+v current %+v history %+v", v, cur, h.Versions)
	}
	w.Must("bob", api.OpServiceStop, api.NameParams{Name: "web"}, nil)
	if ex := explain(t, w, "alice", "bob", "service.stop", "web"); ex.Decision.Rule != "role:bob@3" {
		t.Fatalf("explain %+v", ex.Decision)
	}
}
