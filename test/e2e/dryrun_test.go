package e2e_test

import (
	"context"
	"github.com/A1rcreach/AirCLI-CTL/internal/testkit/world"
	"slices"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlaudit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// TestDryRunWritesNothing: a dry run of every previewable write answers
// the change it would make and writes nothing: no version, no
// assignment, no revision bump; its audit result says dry-run.
func TestDryRunWritesNothing(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("deployer2", "service.restart")
	w.Permit("roller", "service.stop")
	w.Permit("roller", "service.start") // version 2
	rev := revision(t, w)
	cur := roleShow(t, w, "member").Role.Version
	var v api.AccessRoleVersionResult
	w.Must("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "member", ExpectVersion: cur, Rules: []api.RoleRule{{Effect: "allow", Ops: []string{"host_user.list"}, Fields: api.AllFields()}}, DryRun: true}, &v)
	if !v.DryRun || v.Version != cur+1 || len(v.Change.Removed) == 0 {
		t.Fatalf("edit preview %+v", v)
	}
	w.Must("alice", api.OpAccessRoleReset, api.AccessRoleResetParams{Name: "member", ExpectVersion: cur, DryRun: true}, &v)
	w.Must("alice", api.OpAccessRoleRollback, api.AccessRoleRollbackParams{Name: "roller", To: 1, ExpectVersion: 2, DryRun: true}, &v)
	var gr api.AccessGrantResult
	w.Must("alice", api.OpAccessGrantCreate, api.AccessGrantCreateParams{Account: "bob", Source: "role", Role: "deployer2", DryRun: true}, &gr)
	if !gr.DryRun || gr.Grant.Role != "deployer2" {
		t.Fatalf("grant create preview %+v", gr)
	}
	bobMemberID := findRoleGrantID(t, w, "alice", "bob", "member")
	w.Must("alice", api.OpAccessGrantRevoke, api.AccessGrantRevokeParams{ID: bobMemberID, DryRun: true}, &gr)
	if !gr.DryRun || gr.Grant.ID != bobMemberID {
		t.Fatalf("grant revoke preview %+v", gr)
	}
	if got := roleShow(t, w, "member").Role.Version; got != cur {
		t.Fatalf("a dry run published version %d", got)
	}
	if got := rolesOf(t, w, "bob"); slices.Contains(got, "deployer2") || !slices.Contains(got, "member") {
		t.Fatalf("a dry run changed bob's roles: %v", got)
	}
	if revision(t, w) != rev {
		t.Fatal("a dry run moved the authorization revision")
	}
	dry := 0
	for _, r := range w.CTLAudit() {
		if r.Phase == ctlaudit.Result && r.Outcome == "dry-run" {
			dry++
		}
	}
	if dry != 5 {
		t.Fatalf("%d dry-run audit results, want 5", dry)
	}
	// a dry run is checked like the write: a stale version conflicts
	if err := w.As("alice", api.OpAccessRoleReset, api.AccessRoleResetParams{Name: "member", ExpectVersion: cur + 7, DryRun: true}, nil); world.Code(err) != api.CodeConflict {
		t.Fatalf("stale dry run: %v", err)
	}
}

// TestDiffImpactCount: a role change names the operations it adds and
// removes under their selectors and counts the accounts holding the role;
// an assignment counts its one account and only what its other roles do
// not grant already.
func TestDiffImpactCount(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	holders := 0
	if err := w.CTLDB.Read(context.Background(), func(tx ctlport.Tx) error {
		as, err := tx.Assignments()
		for _, roles := range as {
			if slices.Contains(roles, "member") {
				holders++
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	cur := roleShow(t, w, "member").Role.Version
	var v api.AccessRoleVersionResult
	w.Must("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "member", ExpectVersion: cur, Rules: []api.RoleRule{
		{Effect: "allow", Ops: []string{"host_user.list"}, Fields: api.AllFields()}, {Effect: "allow", Ops: []string{"service.restart"}, When: []api.Cond{condEq("resource.name", "web")}, Fields: api.AllFields()}}}, &v)
	if v.DryRun || v.Change.Accounts != int64(holders) || holders == 0 {
		t.Fatalf("accounts %d, holders %d", v.Change.Accounts, holders)
	}
	if len(v.Change.Added) != 1 || !slices.Equal(v.Change.Added[0].Ops, []string{"service.restart"}) || len(v.Change.Added[0].When) != 1 {
		t.Fatalf("added %+v", v.Change.Added)
	}
	removed := 0
	for _, r := range v.Change.Removed {
		removed += len(r.Ops)
		if slices.Contains(r.Ops, "host_user.list") {
			t.Fatal("a kept operation counted as removed")
		}
	}
	if removed == 0 {
		t.Fatal("nothing removed")
	}
}

// TestNoEscalation: changing what anyone may do takes admin, and admin is
// never part of a role's rules: an account without admin can neither
// write a role nor assign one, so it cannot give anyone (itself
// included) a permission it lacks.
func TestNoEscalation(t *testing.T) {
	t.Parallel()
	w := world.New(t)
	w.Permit("bob", "service.restart", "service.stop", "service.start")
	cur := roleShow(t, w, "member").Role.Version
	tries := []struct {
		op     api.Op
		params any
	}{
		{api.OpAccessRoleCreate, api.AccessRoleParams{Name: "mine", Rules: []api.RoleRule{{Effect: "allow", Ops: []string{"service.restart"}, Fields: api.AllFields()}}}},
		{api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "member", ExpectVersion: cur, Rules: []api.RoleRule{{Effect: "allow", Ops: []string{"service.uninstall"}, Fields: api.AllFields()}}, DryRun: true}},
		{api.OpAccessGrantCreate, api.AccessGrantCreateParams{Account: "bob", Source: "role", Role: "admin"}},
		{api.OpIdentityAccountCreate, api.AccountCreateParams{Name: "bob2"}},
	}
	for _, tr := range tries {
		err := w.As("bob", tr.op, tr.params, nil)
		if world.Code(err) != api.CodeDenied {
			t.Errorf("%s by a non-admin: %v", tr.op, err)
		}
	}
}
