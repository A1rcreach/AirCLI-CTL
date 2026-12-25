package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	dpol "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

const sqliteTestTemplateKeyID = "sqlite-pkg-template-key"

var freshTestSeed = Seed{
	MemberRules:  []dpol.Rule{{Effect: dpol.EffectAllow, Actions: []string{"system.status"}, Fields: dpol.AllFields()}},
	MemberDigest: "seed-member-digest",
}

type cachedTemplate struct {
	once  sync.Once
	bytes []byte
	err   error
}

func (c *cachedTemplate) get(seed ...Seed) ([]byte, error) {
	c.once.Do(func() {
		dir, err := os.MkdirTemp("", "airctl-ctlsqlite-tpl-*")
		if err != nil {
			c.err = err
			return
		}
		defer os.RemoveAll(dir)
		if err := os.Chmod(dir, 0o700); err != nil {
			c.err = err
			return
		}
		src := filepath.Join(dir, "ctl.db")
		db, err := Open(src, sqliteTestTemplateKeyID, seed...)
		if err != nil {
			c.err = err
			return
		}
		snap := filepath.Join(dir, "snap.db")
		err = db.Snapshot(context.Background(), snap)
		closeErr := db.Close()
		if err != nil {
			c.err = err
			return
		}
		if closeErr != nil {
			c.err = closeErr
			return
		}
		c.bytes, c.err = os.ReadFile(snap)
	})
	return c.bytes, c.err
}

var (
	plainTemplate  cachedTemplate
	seededTemplate cachedTemplate
)

func openFromTemplate(t testing.TB, tpl *cachedTemplate, keyID string, seed ...Seed) *DB {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "airctl")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "ctl.db")
	if keyID != "" {
		raw, err := tpl.get(seed...)
		if err != nil {
			t.Fatalf("sqlite template: %v", err)
		}
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db, err := Open(p, keyID, seed...)
	if err != nil {
		t.Fatal(err)
	}
	if keyID != "" && keyID != sqliteTestTemplateKeyID {
		if err := db.Write(context.Background(), func(tx port.Tx) error {
			return tx.PutMasterKeyID(keyID)
		}); err != nil {
			_ = db.Close()
			t.Fatalf("set master key ID: %v", err)
		}
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// openTestDB opens a fresh unseeded ctl.db initialized from a cached snapshot template.
func openTestDB(t testing.TB, keyID string) *DB {
	t.Helper()
	return openFromTemplate(t, &plainTemplate, keyID)
}

// openFreshSeededDB opens a fresh ctl.db initialized with freshTestSeed from a cached template.
func openFreshSeededDB(t testing.TB) *DB {
	t.Helper()
	return openFromTemplate(t, &seededTemplate, "k1", freshTestSeed)
}
