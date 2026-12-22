package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func fresh(t *testing.T) *DB {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "airctl")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "ctl.db"), "k1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// A fresh database presets the built-in roles only (no operator seed):
// admin without versions, user at version 1, its managed template; no
// assignment.
func TestFreshDBHasNoCustomRoles(t *testing.T) {
	s := fresh(t)
	if err := s.Read(context.Background(), func(tx port.Tx) error {
		roles, err := tx.ListRoles()
		if err != nil || len(roles) != 2 || roles[0].Name != policy.RoleAdmin || roles[0].Current != 0 || !roles[0].Builtin ||
			roles[1].Name != policy.RoleMember || roles[1].Current != 1 || !roles[1].Builtin {
			t.Errorf("roles %+v %v", roles, err)
		}
		v, err := tx.Version(policy.RoleMember, 1)
		if err != nil || v.Source != policy.SourceManaged || v.Digest != policy.Digest(policy.MemberTemplate()) || v.TemplateDigest != v.Digest {
			t.Errorf("user version 1 %+v %v", v, err)
		}
		if vs, err := tx.Versions(policy.RoleAdmin); err != nil || len(vs) != 0 {
			t.Errorf("admin versions %v %v", vs, err)
		}
		held, err := tx.Assignments()
		if err != nil || len(held) != 0 {
			t.Errorf("assignments %v %v", held, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// A version is written once: the repository has no way to change or
// delete one, the database refuses an update, and a change appends a
// version and moves the pointer. Deleting a custom role takes its
// versions along.
func TestVersionsImmutable(t *testing.T) {
	rt := reflect.TypeFor[port.PolicyRepo]()
	for i := 0; i < rt.NumMethod(); i++ {
		n := rt.Method(i).Name
		if strings.Contains(n, "Version") && (strings.HasPrefix(n, "Update") || strings.HasPrefix(n, "Delete") || strings.HasPrefix(n, "Put") || strings.HasPrefix(n, "Set")) {
			t.Errorf("PolicyRepo.%s changes a version", n)
		}
	}
	s := fresh(t)
	ctx := context.Background()
	rules := []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{"service.stop"}}}
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.CreateRole(policy.Role{Name: "ops", CreatedBy: "a", CreatedAt: 1}, policy.Version{Role: "ops", Version: 1, Rules: rules, Digest: policy.Digest(rules), Source: policy.SourceEdit, CreatedBy: "a", CreatedAt: 1}); err != nil {
			return err
		}
		if err := tx.CreateRole(policy.Role{Name: "ops"}, policy.Version{Role: "ops", Version: 1, Source: policy.SourceEdit}); fault.KindOf(err) != fault.Conflict {
			t.Errorf("second create: %v", err)
		}
		if err := tx.AddVersion(policy.Version{Role: "ops", Version: 2, Rules: nil, Digest: policy.Digest(nil), Source: policy.SourceEdit, CreatedBy: "a", CreatedAt: 2}); err != nil {
			return err
		}
		if err := tx.AddVersion(policy.Version{Role: "ops", Version: 2, Source: policy.SourceEdit}); err == nil {
			t.Error("version 2 written twice")
		}
		if err := tx.AddVersion(policy.Version{Role: policy.RoleAdmin, Version: 1, Source: policy.SourceEdit}); err == nil {
			t.Error("admin got a version")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Write(ctx, func(tx port.Tx) error {
		_, err := tx.(*txn).exec(`UPDATE access_role_versions SET rules='[]' WHERE role='ops' AND version=1`)
		return err
	}); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Errorf("update of a version: %v", err)
	}
	_ = s.Read(ctx, func(tx port.Tx) error {
		r, _ := tx.Role("ops")
		v, _ := tx.Version("ops", 1)
		cur, _ := tx.Current([]string{"ops", policy.RoleAdmin, policy.RoleMember})
		if r.Current != 2 || len(v.Rules) != 1 || len(cur) != 2 || cur[0].Version != 2 || cur[1].Role != policy.RoleMember {
			t.Errorf("role %+v version 1 %+v current %+v", r, v, cur)
		}
		return nil
	})
	if err := s.Write(ctx, func(tx port.Tx) error { return tx.DeleteRole("ops") }); err != nil {
		t.Fatal(err)
	}
	_ = s.Read(ctx, func(tx port.Tx) error {
		if vs, err := tx.Versions("ops"); err != nil || len(vs) != 0 {
			t.Errorf("versions outlived the role: %v %v", vs, err)
		}
		return nil
	})
	_ = s.Write(ctx, func(tx port.Tx) error {
		if err := tx.DeleteRole(policy.RoleMember); fault.KindOf(err) != fault.NotFound {
			t.Errorf("built-in role deleted: %v", err)
		}
		return nil
	})
}

// Assignments: unique per account and role, sorted, and deleted with the
// account.
func TestAssignments(t *testing.T) {
	s := fresh(t)
	ctx := context.Background()
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.PutAccount(port.Account{User: "ops", CreatedAt: 1, UpdatedAt: 1}); err != nil {
			return err
		}
		if err := tx.CreateRole(policy.Role{Name: "stopper", CreatedBy: "a", CreatedAt: 1}, policy.Version{Role: "stopper", Version: 1, Source: policy.SourceEdit, CreatedBy: "a", CreatedAt: 1}); err != nil {
			return err
		}
		if err := tx.Assign("ops", "nosuchrole"); err == nil {
			t.Error("assigned a role that does not exist")
		}
		for _, r := range []string{"stopper", "member"} {
			if err := tx.Assign("ops", r); err != nil {
				return err
			}
		}
		if err := tx.Assign("ops", "member"); fault.KindOf(err) != fault.Conflict {
			t.Errorf("second assign: %v", err)
		}
		if err := tx.Assign("ghost", "member"); err == nil {
			t.Error("assigned a role to no account")
		}
		if err := tx.Unassign("ops", "nope"); fault.KindOf(err) != fault.NotFound {
			t.Errorf("unassign of a role not held: %v", err)
		}
		roles, err := tx.RolesOf("ops")
		if err != nil || len(roles) != 2 || roles[0] != "member" || roles[1] != "stopper" {
			t.Errorf("roles of ops %v %v", roles, err)
		}
		holders, err := tx.RoleHolders("stopper")
		if err != nil || len(holders) != 1 || holders[0] != "ops" {
			t.Errorf("holders %v %v", holders, err)
		}
		return tx.DeleteAccount("ops")
	}); err != nil {
		t.Fatal(err)
	}
	_ = s.Read(ctx, func(tx port.Tx) error {
		if held, err := tx.Assignments(); err != nil || len(held) != 0 {
			t.Errorf("assignments outlived the account: %v %v", held, err)
		}
		return nil
	})
}
