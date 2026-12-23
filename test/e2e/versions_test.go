package e2e_test

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
)

func roleShow(t *testing.T, w *world.World, name string) api.AccessRoleResult {
	t.Helper()
	var r api.AccessRoleResult
	w.Must("alice", api.OpAccessRoleShow, api.NameParams{Name: name}, &r)
	return r
}

// An edit names the version it changes: a stale one is refused
// (AIR-CONFLICT) and publishes nothing.
func TestEditStaleVersionConflict(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	rules := []api.RoleRule{{Effect: "allow", Ops: []string{"service.stop"}, Fields: api.AllFields()}}
	w.Must("alice", api.OpAccessRoleCreate, api.AccessRoleParams{Name: "ops", Rules: rules}, nil)
	var v api.AccessRoleVersionResult
	w.Must("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "ops", ExpectVersion: 1, Rules: append(rules, api.RoleRule{Effect: "allow", Ops: []string{"service.start"}, Fields: api.AllFields()})}, &v)
	if v.Version != 2 {
		t.Fatalf("edit published %+v", v)
	}
	if err := w.As("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "ops", ExpectVersion: 1, Rules: rules}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("stale edit: %v", err)
	}
	if err := w.As("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "ops", Rules: rules}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("edit without expect_version: %v", err)
	}
	if r := roleShow(t, w, "ops"); r.Role.Version != 2 || r.Current == nil || len(r.Current.Rules) != 2 || r.Current.Source != "edit" || r.Current.Digest != v.Digest {
		t.Fatalf("after a refused edit: %+v", r)
	}
}

// Reset publishes the managed template of user as a new version (the
// old versions stay); it applies to user only.
func TestResetPublishesTemplateAsNewVersion(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	tmpl := roleShow(t, w, "member").Current
	if tmpl.Version != 1 || tmpl.Source != "managed" || tmpl.Digest != tmpl.TemplateDigest {
		t.Fatalf("fresh member %+v", tmpl)
	}
	w.Must("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "member", ExpectVersion: 1, Rules: []api.RoleRule{{Effect: "allow", Ops: []string{"host_user.list"}, Fields: api.AllFields()}}}, nil)
	if err := w.As("bob", api.OpServiceList, api.Empty{}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("a public read the edited user role no longer lists: %v", err)
	}
	if err := w.As("alice", api.OpAccessRoleReset, api.AccessRoleResetParams{Name: "ops", ExpectVersion: 1}, nil); world.Code(err) != api.CodeInvalid {
		t.Fatalf("reset of a role without a managed template: %v", err)
	}
	var v api.AccessRoleVersionResult
	w.Must("alice", api.OpAccessRoleReset, api.AccessRoleResetParams{Name: "member", ExpectVersion: 2}, &v)
	cur := roleShow(t, w, "member").Current
	if v.Version != 3 || cur.Version != 3 || cur.Source != "reset" || cur.Digest != tmpl.Digest {
		t.Fatalf("reset %+v current %+v", v, cur)
	}
	w.Must("bob", api.OpServiceList, api.Empty{}, nil)
	var h api.AccessRoleHistoryResult
	w.Must("alice", api.OpAccessRoleHistory, api.NameParams{Name: "member"}, &h)
	if len(h.Versions) != 3 || h.Versions[0].Source != "managed" || h.Versions[1].Source != "edit" || h.Versions[2].Source != "reset" {
		t.Fatalf("history %+v", h.Versions)
	}
}

// Rollback publishes a copy of an earlier version as the next version:
// the pointer moves forward, history is never rewritten.
func TestRollbackMovesPointer(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	installPlain(t, w, "web")
	w.Permit("bob", "service.stop")
	w.Must("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "bob", ExpectVersion: 1, Rules: []api.RoleRule{}}, nil)
	if err := w.As("bob", api.OpServiceStop, api.NameParams{Name: "web"}, nil); world.Code(err) != api.CodeDenied {
		t.Fatalf("version 2 still stops: %v", err)
	}
	for _, p := range []api.AccessRoleRollbackParams{{Name: "bob", To: 1, ExpectVersion: 1}, {Name: "bob", To: 9, ExpectVersion: 2}, {Name: "bob", To: 2, ExpectVersion: 2}} {
		if err := w.As("alice", api.OpAccessRoleRollback, p, nil); world.Code(err) == "" {
			t.Errorf("rollback %+v accepted", p)
		}
	}
	var v api.AccessRoleVersionResult
	w.Must("alice", api.OpAccessRoleRollback, api.AccessRoleRollbackParams{Name: "bob", To: 1, ExpectVersion: 2}, &v)
	cur := roleShow(t, w, "bob").Current
	var h api.AccessRoleHistoryResult
	w.Must("alice", api.OpAccessRoleHistory, api.NameParams{Name: "bob"}, &h)
	if v.Version != 3 || cur.Source != "rollback" || cur.Digest != h.Versions[0].Digest || len(h.Versions) != 3 {
		t.Fatalf("rollback %+v current %+v history %+v", v, cur, h.Versions)
	}
	w.Must("bob", api.OpServiceStop, api.NameParams{Name: "web"}, nil)
	if ex := explain(t, w, "alice", "bob", "service.stop", "web"); ex.Decision.Rule != "role/bob@3" {
		t.Fatalf("explain %+v", ex.Decision)
	}
}
