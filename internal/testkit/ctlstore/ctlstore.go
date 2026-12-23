// Package ctlstore opens fresh CTL databases (ctl.db) for tests.
package ctlstore

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	ctlsqlite "github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/sqlite"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/authz"
	ctlport "github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

const templateKeyID = "ctlstore-template-key"

var (
	tplOnce  sync.Once
	tplBytes []byte
	tplErr   error
)

func templateDB() ([]byte, error) {
	tplOnce.Do(func() {
		dir, err := os.MkdirTemp("", "airctl-ctlstore-tpl-*")
		if err != nil {
			tplErr = err
			return
		}
		defer os.RemoveAll(dir)
		if err := os.Chmod(dir, 0o700); err != nil {
			tplErr = err
			return
		}
		src := filepath.Join(dir, "ctl.db")
		memberRules := authz.MemberTemplate()
		db, err := ctlsqlite.Open(src, templateKeyID, ctlsqlite.Seed{
			MemberRules:  memberRules,
			MemberDigest: authz.RuleDigest(memberRules),
		})
		if err != nil {
			tplErr = err
			return
		}
		snap := filepath.Join(dir, "snap.db")
		err = db.Snapshot(context.Background(), snap)
		closeErr := db.Close()
		if err != nil {
			tplErr = err
			return
		}
		if closeErr != nil {
			tplErr = closeErr
			return
		}
		tplBytes, tplErr = os.ReadFile(snap)
	})
	return tplBytes, tplErr
}

// New opens a fresh ctl.db in a private directory, closed at cleanup,
// its rows sealed under the master key keyID names.
func New(t testing.TB, keyID string) *ctlsqlite.DB {
	t.Helper()
	db, _ := NewPath(t, keyID)
	return db
}

// NewPath is New that also reports the database's path.
func NewPath(t testing.TB, keyID string) (*ctlsqlite.DB, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "airctl")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "ctl.db")
	memberRules := authz.MemberTemplate()
	seed := ctlsqlite.Seed{MemberRules: memberRules, MemberDigest: authz.RuleDigest(memberRules)}
	if keyID != "" {
		raw, err := templateDB()
		if err != nil {
			t.Fatalf("ctlstore template: %v", err)
		}
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db, err := ctlsqlite.Open(p, keyID, seed)
	if err != nil {
		t.Fatal(err)
	}
	if keyID != "" && keyID != templateKeyID {
		if err := db.Write(context.Background(), func(tx ctlport.Tx) error {
			return tx.PutMasterKeyID(keyID)
		}); err != nil {
			_ = db.Close()
			t.Fatal(fmt.Errorf("ctlstore set master key ID: %w", err))
		}
	}
	t.Cleanup(func() { db.Close() })
	return db, p
}
