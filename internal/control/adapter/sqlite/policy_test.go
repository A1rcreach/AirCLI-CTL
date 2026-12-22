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
			t.Errorf("member version 1 %+v %v", v, err)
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

func TestRoleGrantsAndCascade(t *testing.T) {
	s := fresh(t)
	ctx := context.Background()
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.PutAccount(port.Account{User: "ops", CreatedAt: 1, UpdatedAt: 1}); err != nil {
			return err
		}
		if err := tx.CreateRole(policy.Role{Name: "stopper", CreatedBy: "a", CreatedAt: 1}, policy.Version{Role: "stopper", Version: 1, Source: policy.SourceEdit, CreatedBy: "a", CreatedAt: 1}); err != nil {
			return err
		}
		if err := tx.PutAccessGrant(policy.Grant{ID: "g-bad", Account: "ops", Source: policy.GrantRole, Role: "nosuchrole", CreatedBy: "root", CreatedAt: 1}); err == nil {
			t.Error("assigned a role that does not exist")
		}
		if err := tx.PutAccessGrant(policy.Grant{ID: "g1", Account: "ops", Source: policy.GrantRole, Role: "stopper", CreatedBy: "root", CreatedAt: 1}); err != nil {
			return err
		}
		if err := tx.PutAccessGrant(policy.Grant{ID: "g2", Account: "ops", Source: policy.GrantRole, Role: "member", CreatedBy: "root", CreatedAt: 2}); err != nil {
			return err
		}
		if err := tx.PutAccessGrant(policy.Grant{ID: "g3", Account: "ops", Source: policy.GrantRole, Role: "member", CreatedBy: "root", CreatedAt: 3}); fault.KindOf(err) != fault.Conflict {
			t.Errorf("duplicate role grant: %v", err)
		}
		if err := tx.PutAccessGrant(policy.Grant{ID: "g4", Account: "ghost", Source: policy.GrantRole, Role: "member", CreatedBy: "root", CreatedAt: 3}); err == nil {
			t.Error("assigned a role to no account")
		}
		if err := tx.DeleteAccessGrant("nope"); fault.KindOf(err) != fault.NotFound {
			t.Errorf("delete nonexistent grant: %v", err)
		}
		held, err := tx.Assignments()
		if err != nil || len(held["ops"]) != 2 || held["ops"][0] != "member" || held["ops"][1] != "stopper" {
			t.Errorf("assignments of ops %v %v", held, err)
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

func TestDeleteExpiredGrantsBumpsRevision(t *testing.T) {
	s := fresh(t)
	ctx := context.Background()
	var revBefore, revAfter int64
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.PutAccount(port.Account{User: "alice", CreatedAt: 1, UpdatedAt: 1}); err != nil {
			return err
		}
		if err := tx.PutAccessGrant(policy.Grant{
			ID: "temp-1", Account: "alice", Source: policy.GrantTemporary,
			Rules:     []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{"service.list"}}},
			NotBefore: 100, NotAfter: 200, CreatedBy: "root", CreatedAt: 100,
		}); err != nil {
			return err
		}
		if err := tx.PutAccessGrant(policy.Grant{
			ID: "direct-1", Account: "alice", Source: policy.GrantDirect,
			Rules:     []policy.Rule{{Effect: policy.EffectAllow, Ops: []string{"service.status"}}},
			CreatedBy: "root", CreatedAt: 100,
		}); err != nil {
			return err
		}
		var err error
		revBefore, err = tx.AuthzRevision()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var deleted int64
	if err := s.Write(ctx, func(tx port.Tx) error {
		var err error
		deleted, err = tx.DeleteExpiredGrants(200)
		if err != nil {
			return err
		}
		revAfter, err = tx.AuthzRevision()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if deleted != 1 {
		t.Fatalf("expected 1 expired grant deleted, got %d", deleted)
	}
	if revAfter <= revBefore {
		t.Fatalf("expected authz_revision to advance after expiry deletion: before=%d after=%d", revBefore, revAfter)
	}
	_ = s.Read(ctx, func(tx port.Tx) error {
		gs, err := tx.GrantsOf("alice")
		if err != nil || len(gs) != 1 || gs[0].ID != "direct-1" {
			t.Fatalf("expected only direct-1 to remain, got %+v err=%v", gs, err)
		}
		return nil
	})
}
