package sqlite

import (
	"context"
	"testing"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Settings: an account's values with its revision, deleted with the
// account; policies need a lock or a floor; system values replace.
func TestSettings(t *testing.T) {
	t.Parallel()
	s := fresh(t)
	ctx := context.Background()
	w := func(f func(tx port.Tx) error) {
		t.Helper()
		if err := s.Write(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	w(func(tx port.Tx) error { return tx.PutAccount(port.Account{User: "bob", CreatedAt: 1, UpdatedAt: 1}) })
	w(func(tx port.Tx) error {
		if err := tx.PutUserSetting("bob", port.UserSetting{Key: "ui.theme", Value: `"light"`, UpdatedAt: 2}); err != nil {
			return err
		}
		if err := tx.PutUserSetting("bob", port.UserSetting{Key: "ui.density", Value: `"compact"`, UpdatedAt: 2}); err != nil {
			return err
		}
		if _, err := tx.BumpSettingsRevision("bob"); err != nil {
			return err
		}
		if _, err := tx.BumpSettingsRevision("nobody"); fault.KindOf(err) != fault.NotFound {
			t.Errorf("bump of no account: %v", err)
		}
		return nil
	})
	if err := s.Write(ctx, func(tx port.Tx) error {
		return tx.PutUserSetting("nobody", port.UserSetting{Key: "ui.theme", Value: "1", UpdatedAt: 2})
	}); err == nil {
		t.Error("a value of no account stored")
	}
	read := func(user string) ([]port.UserSetting, int64) {
		var vs []port.UserSetting
		var rev int64
		if err := s.Read(ctx, func(tx port.Tx) error {
			var err error
			vs, rev, err = tx.UserSettings(user)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return vs, rev
	}
	if vs, rev := read("bob"); len(vs) != 2 || rev != 1 || vs[1].Value != `"light"` {
		t.Fatalf("bob: %+v rev %d", vs, rev)
	}
	w(func(tx port.Tx) error { return tx.DeleteUserSettings("bob", []string{"ui.theme"}) })
	if vs, _ := read("bob"); len(vs) != 1 || vs[0].Key != "ui.density" {
		t.Fatalf("after deleting one: %+v", vs)
	}
	w(func(tx port.Tx) error { return tx.DeleteAccount("bob") })
	var n int
	if err := s.Read(ctx, func(tx port.Tx) error {
		return tx.(*txn).tx.QueryRow("SELECT count(*) FROM account_settings").Scan(&n)
	}); err != nil || n != 0 {
		t.Fatalf("values outlived their account: %d %v", n, err)
	}
	if err := s.Write(ctx, func(tx port.Tx) error {
		return tx.PutSettingPolicy(port.SettingLock{Key: "ui.x", UpdatedBy: "a", UpdatedAt: 1})
	}); err == nil {
		t.Error("a policy with neither lock nor floor stored")
	}
	floor, lock := int64(900), `"UTC"`
	w(func(tx port.Tx) error {
		return tx.PutSettingPolicy(port.SettingLock{Key: "ui.a", Floor: &floor, UpdatedBy: "a", UpdatedAt: 1})
	})
	w(func(tx port.Tx) error {
		return tx.PutSettingPolicy(port.SettingLock{Key: "ui.b", Lock: &lock, UpdatedBy: "a", UpdatedAt: 1})
	})
	w(func(tx port.Tx) error {
		ps, err := tx.ListSettingPolicies()
		if len(ps) != 2 || *ps[0].Floor != 900 || ps[0].Lock != nil || *ps[1].Lock != lock || ps[1].Floor != nil {
			t.Errorf("policies %+v", ps)
		}
		if ok, err := tx.DeleteSettingPolicy("ui.a"); !ok || err != nil {
			t.Errorf("delete: %v %v", ok, err)
		}
		if ok, _ := tx.DeleteSettingPolicy("ui.a"); ok {
			t.Error("deleted twice")
		}
		return err
	})
	w(func(tx port.Tx) error {
		return tx.PutSystemSetting(port.SystemSetting{Key: "cert.notice_days", Value: "30", UpdatedBy: "a", UpdatedAt: 1})
	})
	w(func(tx port.Tx) error {
		return tx.PutSystemSetting(port.SystemSetting{Key: "cert.notice_days", Value: "40", UpdatedBy: "b", UpdatedAt: 2})
	})
	w(func(tx port.Tx) error {
		ss, err := tx.ListSystemSettings()
		if len(ss) != 1 || ss[0].Value != "40" || ss[0].UpdatedBy != "b" {
			t.Errorf("system %+v", ss)
		}
		return err
	})
}
