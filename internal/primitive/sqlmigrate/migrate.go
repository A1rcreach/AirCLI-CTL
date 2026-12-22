// Package sqlmigrate stamps and requires the current SQLite schema
// identity (PRAGMA user_version plus sqlite_master). There is no forward
// migration: an existing database that is not the current schema is refused.
// Fresh databases are stamped at create time.
//
// Development builds keep one current schema only (no upgrade chain).
package sqlmigrate

import (
	"context"
	"database/sql"
	"fmt"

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

// Stamp sets PRAGMA user_version to Current inside an existing initialization tx.
func Stamp(tx *sql.Tx) error {
	_, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, Current))
	return err
}

func schemaObjects(ctx context.Context, schema string) ([]masterObject, error) {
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
	return readObjects(ctx, mem)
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
