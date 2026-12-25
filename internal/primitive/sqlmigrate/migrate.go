// Package sqlmigrate stamps and requires the current SQLite schema
// identity (PRAGMA user_version plus sqlite_master). There is no forward
// migration: an existing database that is not the current schema is refused.
// Fresh databases are stamped at create time.
//
// Development builds keep one current schema only (no upgrade chain).
package sqlmigrate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	_ "modernc.org/sqlite"
)

// Current is the only schema stamp this binary accepts or writes.
const Current = 1

const masterQuery = `SELECT type, name, tbl_name, COALESCE(sql, '') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name`

type masterObject struct {
	typ, name, table, sql string
}

// Require opens an existing database only when PRAGMA user_version is
// Current and sqlite_master matches schema. A missing stamp, another
// stamp, or a drifted structure is refused (recreate the database or
// restore a matching backup).
func Require(ctx context.Context, db *sql.DB, schema string) error {
	var cur int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&cur); err != nil {
		return fmt.Errorf("sqlmigrate: read user_version: %w", err)
	}
	if cur != Current {
		return fault.User(fault.Conflict, "err.detail.host.database_schema_version_stamp_recreate_airctl", map[string]string{"stamp": fmt.Sprint(cur)}, "database schema stamp %d is not the current stamp; recreate it with this airctl or restore a matching backup", cur)
	}
	want, err := schemaObjects(ctx, schema)
	if err != nil {
		return err
	}
	got, err := readObjects(ctx, db)
	if err != nil {
		return err
	}
	if diff := firstDiff(want, got); diff != "" {
		return fault.User(fault.Conflict, "err.detail.host.database_schema_mismatch_recreate_airctl", map[string]string{"object": diff}, "database schema does not match this airctl (%s); recreate the database or restore a matching backup", diff)
	}
	return nil
}

// Ensure initializes db with schema (and optional seed) when empty, or
// verifies that an existing database matches schema via Require. There is
// no forward migration: any non-empty database that does not match schema
// is refused.
func Ensure(ctx context.Context, db *sql.DB, schema string, seed func(*sql.Tx) error) error {
	fresh, err := emptyDatabase(ctx, db)
	if err != nil {
		return err
	}
	if !fresh {
		return Require(ctx, db, schema)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("sqlmigrate: apply schema: %w", err)
	}
	if seed != nil {
		if err := seed(tx); err != nil {
			return err
		}
	}
	if err := Stamp(tx); err != nil {
		return fmt.Errorf("sqlmigrate: stamp schema version: %w", err)
	}
	return tx.Commit()
}

// Stamp sets PRAGMA user_version to Current inside an existing initialization tx.
func Stamp(tx *sql.Tx) error {
	_, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, Current))
	return err
}

func emptyDatabase(ctx context.Context, db *sql.DB) (bool, error) {
	var n, ver int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'`).Scan(&n); err != nil {
		return false, fmt.Errorf("sqlmigrate: count sqlite_master: %w", err)
	}
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&ver); err != nil {
		return false, fmt.Errorf("sqlmigrate: read user_version: %w", err)
	}
	return n == 0 && ver == 0, nil
}

// schemaObjectsCache memoizes the deterministic sqlite_master objects produced
// by applying a schema string to a fresh in-memory SQLite database. Schema SQL
// strings are compile-time constants; caching avoids re-parsing and executing
// full DDL on every Open/Require/SchemaIdentity call.
var schemaObjectsCache sync.Map // map[string][]masterObject

func schemaObjects(ctx context.Context, schema string) ([]masterObject, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cached, ok := schemaObjectsCache.Load(schema); ok {
		return cached.([]masterObject), nil
	}
	mem, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, fmt.Errorf("sqlmigrate: open reference schema: %w", err)
	}
	defer mem.Close()
	mem.SetMaxOpenConns(1)
	if err := mem.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("sqlmigrate: open reference schema: %w", err)
	}
	if _, err := mem.ExecContext(ctx, schema); err != nil {
		return nil, fmt.Errorf("sqlmigrate: apply reference schema: %w", err)
	}
	objs, err := readObjects(ctx, mem)
	if err != nil {
		return nil, err
	}
	schemaObjectsCache.Store(schema, objs)
	return objs, nil
}

func readObjects(ctx context.Context, db *sql.DB) ([]masterObject, error) {
	rows, err := db.QueryContext(ctx, masterQuery)
	if err != nil {
		return nil, fmt.Errorf("sqlmigrate: read sqlite_master: %w", err)
	}
	defer rows.Close()
	var out []masterObject
	for rows.Next() {
		var o masterObject
		if err := rows.Scan(&o.typ, &o.name, &o.table, &o.sql); err != nil {
			return nil, fmt.Errorf("sqlmigrate: read sqlite_master: %w", err)
		}
		out = append(out, o)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlmigrate: read sqlite_master: %w", err)
	}
	return out, nil
}

func firstDiff(want, got []masterObject) string {
	i, j := 0, 0
	for i < len(want) && j < len(got) {
		if want[i] == got[j] {
			i++
			j++
			continue
		}
		if objectLess(want[i], got[j]) {
			return "missing " + want[i].typ + " " + want[i].name
		}
		if objectLess(got[j], want[i]) {
			return "extra " + got[j].typ + " " + got[j].name
		}
		return "changed " + want[i].typ + " " + want[i].name
	}
	if i < len(want) {
		return "missing " + want[i].typ + " " + want[i].name
	}
	if j < len(got) {
		return "extra " + got[j].typ + " " + got[j].name
	}
	return ""
}

func objectLess(a, b masterObject) bool {
	if a.typ != b.typ {
		return a.typ < b.typ
	}
	return a.name < b.name
}

// Identity returns a deterministic SHA-256 hex digest of db's PRAGMA
// user_version and sqlite_master definitions.
func Identity(ctx context.Context, db *sql.DB) (string, error) {
	var ver int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&ver); err != nil {
		return "", fmt.Errorf("sqlmigrate: read user_version: %w", err)
	}
	objs, err := readObjects(ctx, db)
	if err != nil {
		return "", err
	}
	return hashObjects(ver, objs), nil
}

// SchemaIdentity returns the deterministic SHA-256 hex digest of schema
// stamped at Current.
func SchemaIdentity(ctx context.Context, schema string) (string, error) {
	objs, err := schemaObjects(ctx, schema)
	if err != nil {
		return "", err
	}
	return hashObjects(Current, objs), nil
}

func hashObjects(ver int, objs []masterObject) string {
	h := sha256.New()
	fmt.Fprintf(h, "user_version=%d\n", ver)
	for _, o := range objs {
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\n", o.typ, o.name, o.table, o.sql)
	}
	return hex.EncodeToString(h.Sum(nil))
}
