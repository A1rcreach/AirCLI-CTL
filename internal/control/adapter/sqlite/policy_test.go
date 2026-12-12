package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

func fresh(t *testing.T) *DB {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "airctl")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "ctl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// A fresh database presets no custom role (no operator seed), no
// permission and no assignment: administrators create roles themselves.
func TestFreshDBHasNoCustomRoles(t *testing.T) {
	s := fresh(t)
	if err := s.Read(context.Background(), func(tx port.Tx) error {
		roles, err := tx.ListRoles()
		if err != nil || len(roles) != 0 {
			t.Errorf("roles %v %v", roles, err)
		}
		perms, err := tx.ListPermissions()
		if err != nil || len(perms) != 0 {
			t.Errorf("permissions %v %v", perms, err)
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

// Assignments: unique per account and role, sorted, and deleted with the
// account.
func TestAssignments(t *testing.T) {
	s := fresh(t)
	ctx := context.Background()
	if err := s.Write(ctx, func(tx port.Tx) error {
		if err := tx.PutAccount(port.Account{User: "ops", CreatedAt: 1, UpdatedAt: 1}); err != nil {
			return err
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
