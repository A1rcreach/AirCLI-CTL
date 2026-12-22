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
