package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	kitschema "github.com/A1rcreach/air-kit/go/authz/schema"
	"github.com/A1rcreach/air-kit/go/authz/spi"
)

func fresh(t *testing.T) *DB {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "airctl")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "ctl.db"), "k1", Seed{MemberRules: []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"system.status"}, Fields: kitschema.AllFields()}}, MemberDigest: "seed-member-digest"})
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
		if err != nil || len(roles) != 2 || roles[0].Name != port.RoleAdmin || roles[0].Current != 0 || !roles[0].Builtin ||
			roles[1].Name != port.RoleMember || roles[1].Current != 1 || !roles[1].Builtin {
			t.Errorf("roles %+v %v", roles, err)
		}
		v, err := tx.Version(port.RoleMember, 1)
		if err != nil || v.Source != port.SourceManaged || v.Digest != "seed-member-digest" || v.TemplateDigest != v.Digest {
			t.Errorf("member version 1 %+v %v", v, err)
		}
		if vs, err := tx.Versions(port.RoleAdmin); err != nil || len(vs) != 0 {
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
	rules := []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"service.stop"}, Fields: kitschema.AllFields()}}
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.CreateRole(port.Role{Name: "ops", CreatedBy: "a", CreatedAt: 1}, port.RoleVersion{Role: "ops", Version: 1, Rules: rules, Digest: "d-rules", Source: port.SourceEdit, CreatedBy: "a", CreatedAt: 1}); err != nil {
			return err
		}
		if err := tx.CreateRole(port.Role{Name: "ops"}, port.RoleVersion{Role: "ops", Version: 1, Source: port.SourceEdit}); fault.KindOf(err) != fault.Conflict {
			t.Errorf("second create: %v", err)
		}
		if err := tx.AddVersion(port.RoleVersion{Role: "ops", Version: 2, Rules: nil, Digest: "d-empty", Source: port.SourceEdit, CreatedBy: "a", CreatedAt: 2}); err != nil {
			return err
		}
		if err := tx.AddVersion(port.RoleVersion{Role: "ops", Version: 2, Source: port.SourceEdit}); err == nil {
			t.Error("version 2 written twice")
		}
		if err := tx.AddVersion(port.RoleVersion{Role: port.RoleAdmin, Version: 1, Source: port.SourceEdit}); err == nil {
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
		cur, _ := tx.Current([]string{"ops", port.RoleAdmin, port.RoleMember})
		if r.Current != 2 || len(v.Rules) != 1 || len(cur) != 2 || cur[0].Version != 2 || cur[1].Role != port.RoleMember {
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
		if err := tx.DeleteRole(port.RoleMember); fault.KindOf(err) != fault.NotFound {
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
		if err := tx.CreateRole(port.Role{Name: "stopper", CreatedBy: "a", CreatedAt: 1}, port.RoleVersion{Role: "stopper", Version: 1, Source: port.SourceEdit, CreatedBy: "a", CreatedAt: 1}); err != nil {
			return err
		}
		if err := tx.PutAccessGrant(port.AccessGrant{ID: "g-bad", Account: "ops", Source: port.GrantRole, Role: "nosuchrole", CreatedBy: "root", CreatedAt: 1}); err == nil {
			t.Error("assigned a role that does not exist")
		}
		if err := tx.PutAccessGrant(port.AccessGrant{ID: "g1", Account: "ops", Source: port.GrantRole, Role: "stopper", CreatedBy: "root", CreatedAt: 1}); err != nil {
			return err
		}
		if err := tx.PutAccessGrant(port.AccessGrant{ID: "g2", Account: "ops", Source: port.GrantRole, Role: "member", CreatedBy: "root", CreatedAt: 2}); err != nil {
			return err
		}
		if err := tx.PutAccessGrant(port.AccessGrant{ID: "g3", Account: "ops", Source: port.GrantRole, Role: "member", CreatedBy: "root", CreatedAt: 3}); fault.KindOf(err) != fault.Conflict {
			t.Errorf("duplicate role grant: %v", err)
		}
		if err := tx.PutAccessGrant(port.AccessGrant{ID: "g4", Account: "ghost", Source: port.GrantRole, Role: "member", CreatedBy: "root", CreatedAt: 3}); err == nil {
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
		if err := tx.PutAccessGrant(port.AccessGrant{
			ID: "temp-1", Account: "alice", Source: port.GrantTemporary,
			Rules:     []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"service.list"}, Fields: kitschema.AllFields()}},
			NotBefore: 100, NotAfter: 200, CreatedBy: "root", CreatedAt: 100,
		}); err != nil {
			return err
		}
		if err := tx.PutAccessGrant(port.AccessGrant{
			ID: "direct-1", Account: "alice", Source: port.GrantDirect,
			Rules:     []spi.Rule{{Effect: spi.EffectAllow, Actions: []string{"service.status"}, Fields: kitschema.AllFields()}},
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
