package sqlmigrate

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

const testSchema = `CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE items(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);
CREATE INDEX items_name ON items(name);
CREATE TRIGGER items_named AFTER INSERT ON items BEGIN UPDATE meta SET value=NEW.name WHERE key='last'; END;`

var memSeq int

func openMem(t *testing.T) *sql.DB {
	t.Helper()
	memSeq++
	db, err := sql.Open("sqlite", "file:mem-"+t.Name()+"-"+strconv.Itoa(memSeq)+"?mode=memory&cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func stampSchema(t *testing.T, db *sql.DB, schema string, stamp int) {
	t.Helper()
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`PRAGMA user_version = ` + strconv.Itoa(stamp)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestRequireMatches(t *testing.T) {
	db := openMem(t)
	stampSchema(t, db, testSchema, Current)
	if err := Require(context.Background(), db, testSchema); err != nil {
		t.Fatal(err)
	}
}

func TestRequireRefusesStamp(t *testing.T) {
	for _, stamp := range []int{0, 2, 3} {
		db := openMem(t)
		schema := testSchema
		if stamp == 0 {
			if _, err := db.Exec(schema); err != nil {
				t.Fatal(err)
			}
		} else {
			stampSchema(t, db, schema, stamp)
		}
		err := Require(context.Background(), db, testSchema)
		if err == nil || !errors.Is(err, fault.Conflict) {
			t.Fatalf("stamp %d: got %v", stamp, err)
		}
	}
}

func TestRequireRefusesDrift(t *testing.T) {
	cases := []string{
		`DROP TABLE items`,
		`DROP TRIGGER items_named`,
		`CREATE TABLE extra(x)`,
		`DROP INDEX items_name`,
	}
	for _, stmt := range cases {
		db := openMem(t)
		stampSchema(t, db, testSchema, Current)
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
		err := Require(context.Background(), db, testSchema)
		if err == nil || !errors.Is(err, fault.Conflict) {
			t.Fatalf("%s: got %v", stmt, err)
		}
	}
	db := openMem(t)
	stampSchema(t, db, testSchema, Current)
	if _, err := db.Exec(`DROP TABLE items`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE items(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, extra TEXT)`); err != nil {
		t.Fatal(err)
	}
	err := Require(context.Background(), db, testSchema)
	if err == nil || !errors.Is(err, fault.Conflict) {
		t.Fatalf("changed column: got %v", err)
	}
}

func TestEnsureCreatesAndVerifies(t *testing.T) {
	db := openMem(t)
	seeded := false
	err := Ensure(context.Background(), db, testSchema, func(tx *sql.Tx) error {
		seeded = true
		_, err := tx.Exec(`INSERT INTO meta(key, value) VALUES ('last', 'init')`)
		return err
	})
	if err != nil {
		t.Fatalf("Ensure fresh: %v", err)
	}
	if !seeded {
		t.Fatal("expected seed callback to run on fresh db")
	}
	// Re-running Ensure on an initialized db verifies without re-seeding.
	seeded = false
	if err := Ensure(context.Background(), db, testSchema, func(tx *sql.Tx) error {
		seeded = true
		return nil
	}); err != nil {
		t.Fatalf("Ensure existing: %v", err)
	}
	if seeded {
		t.Fatal("seed must not run on an existing db")
	}
}

func TestEnsureRollsBackOnSeedError(t *testing.T) {
	db := openMem(t)
	want := errors.New("seed failed")
	if err := Ensure(context.Background(), db, testSchema, func(*sql.Tx) error { return want }); !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
	fresh, err := emptyDatabase(context.Background(), db)
	if err != nil || !fresh {
		t.Fatalf("db should remain empty after seed rollback: fresh=%v err=%v", fresh, err)
	}
}

func TestEnsureRefusesDriftedExisting(t *testing.T) {
	db := openMem(t)
	stampSchema(t, db, testSchema, Current)
	if _, err := db.Exec(`DROP INDEX items_name`); err != nil {
		t.Fatal(err)
	}
	if err := Ensure(context.Background(), db, testSchema, nil); err == nil || !errors.Is(err, fault.Conflict) {
		t.Fatalf("got %v, want Conflict", err)
	}
}

func TestSchemaObjectsCacheRespectsCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := SchemaIdentity(ctx, testSchema); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled ctx got %v, want context.Canceled", err)
	}
	id1, err := SchemaIdentity(context.Background(), testSchema)
	if err != nil {
		t.Fatalf("first SchemaIdentity: %v", err)
	}
	id2, err := SchemaIdentity(context.Background(), testSchema)
	if err != nil {
		t.Fatalf("second SchemaIdentity: %v", err)
	}
	if id1 != id2 || id1 == "" {
		t.Fatalf("cached SchemaIdentity mismatch: %q vs %q", id1, id2)
	}
}
