package world

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	ctlaudit "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// TestDryRunWritesNothing: a dry run of every previewable write answers
// the change it would make and writes nothing: no version, no
// assignment, no revision bump; its audit result says dry-run.
func TestDryRunWritesNothing(t *testing.T) {
	w := New(t)
	w.Permit("deployer2", "service.restart")
	w.Permit("roller", "service.stop")
	w.Permit("roller", "service.start") // version 2
	rev := revision(t, w)
	cur := roleShow(t, w, "member").Role.Version
	var v api.AccessRoleVersionResult
	w.Must("alice", api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "member", ExpectVersion: cur, Rules: []api.RoleRule{{Effect: "allow", Ops: []string{"host_user.list"}}}, DryRun: true}, &v)
	if !v.DryRun || v.Version != cur+1 || len(v.Change.Removed) == 0 {
		t.Fatalf("edit preview %+v", v)
	}
	w.Must("alice", api.OpAccessRoleReset, api.AccessRoleResetParams{Name: "member", ExpectVersion: cur, DryRun: true}, &v)
	w.Must("alice", api.OpAccessRoleRollback, api.AccessRoleRollbackParams{Name: "roller", To: 1, ExpectVersion: 2, DryRun: true}, &v)
	var a api.AccountRoleResult
	w.Must("alice", api.OpIdentityAccountRoleAdd, api.AccountRoleParams{Name: "bob", Role: "deployer2", DryRun: true}, &a)
	if !a.DryRun || a.Change.Accounts != 1 || len(a.Change.Added) != 1 || a.Change.Added[0].Ops[0] != "service.restart" {
		t.Fatalf("assignment preview %+v", a)
	}
	w.Must("alice", api.OpIdentityAccountRoleRemove, api.AccountRoleParams{Name: "bob", Role: "member", DryRun: true}, &a)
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
	if err := w.As("alice", api.OpAccessRoleReset, api.AccessRoleResetParams{Name: "member", ExpectVersion: cur + 7, DryRun: true}, nil); Code(err) != api.CodeConflict {
		t.Fatalf("stale dry run: %v", err)
	}
}

// TestDiffImpactCount: a role change names the operations it adds and
// removes under their selectors and counts the accounts holding the role;
// an assignment counts its one account and only what its other roles do
// not grant already.
func TestDiffImpactCount(t *testing.T) {
	w := New(t)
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
		{Effect: "allow", Ops: []string{"host_user.list"}}, {Effect: "allow", Ops: []string{"service.restart"}, Selector: api.Selector{Attrs: map[string][]string{"name": {"web"}}}}}}, &v)
	if v.DryRun || v.Change.Accounts != int64(holders) || holders == 0 {
		t.Fatalf("accounts %d, holders %d", v.Change.Accounts, holders)
	}
	if len(v.Change.Added) != 1 || !slices.Equal(v.Change.Added[0].Ops, []string{"service.restart"}) || !slices.Equal(v.Change.Added[0].Selector.Attrs["name"], []string{"web"}) {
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
	// bob already holds user: giving him a role with the same rules adds nothing
	w.Must("alice", api.OpAccessRoleCreate, api.AccessRoleParams{Name: "same", Rules: []api.RoleRule{{Effect: "allow", Ops: []string{"host_user.list"}}}}, nil)
	var a api.AccountRoleResult
	w.Must("alice", api.OpIdentityAccountRoleAdd, api.AccountRoleParams{Name: "bob", Role: "same"}, &a)
	if a.Change.Accounts != 1 || len(a.Change.Added) != 0 || len(a.Change.Removed) != 0 {
		t.Fatalf("assignment change %+v", a.Change)
	}
	w.Must("alice", api.OpIdentityAccountRoleAdd, api.AccountRoleParams{Name: "bob", Role: "admin", DryRun: true}, &a)
	if !a.Change.Admin {
		t.Fatalf("admin not shown: %+v", a.Change)
	}
}

// TestNoEscalation: changing what anyone may do takes admin, and admin is
// never part of a role's rules: an account without admin can neither
// write a role nor assign one, so it cannot give anyone (itself
// included) a permission it lacks.
func TestNoEscalation(t *testing.T) {
	w := New(t)
	w.Permit("bob", "service.restart", "service.stop", "service.start")
	cur := roleShow(t, w, "member").Role.Version
	tries := []struct {
		op     api.Op
		params any
	}{
		{api.OpAccessRoleCreate, api.AccessRoleParams{Name: "mine", Rules: []api.RoleRule{{Effect: "allow", Ops: []string{"service.restart"}}}}},
		{api.OpAccessRoleEdit, api.AccessRoleEditParams{Name: "member", ExpectVersion: cur, Rules: []api.RoleRule{{Effect: "allow", Ops: []string{"service.uninstall"}}}, DryRun: true}},
		{api.OpIdentityAccountRoleAdd, api.AccountRoleParams{Name: "bob", Role: "admin"}},
		{api.OpIdentityAccountCreate, api.AccountCreateParams{Name: "bob2", Roles: []string{"bob"}}},
	}
	for _, tr := range tries {
		err := w.As("bob", tr.op, tr.params, nil)
		if Code(err) != api.CodeDenied || !strings.Contains(err.Error(), "err.detail.host.op_denied") {
			t.Errorf("%s by a non-admin: %v", tr.op, err)
		}
	}
}
