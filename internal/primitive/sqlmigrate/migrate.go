// Package sqlmigrate stamps and requires a single current SQLite schema
// version (PRAGMA user_version). There is no forward migration: an existing
// database whose version differs from the binary is refused. Fresh databases
// are stamped at create time.
//
// Development builds keep one current schema only (no upgrade chain).
package sqlmigrate

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Require opens an existing database only when PRAGMA user_version equals
// current. A newer or older schema is refused (restore a matching backup or
// recreate the database). snapshotDir and dbBase are ignored; kept so call
// sites stay explicit about where upgrades would have written snapshots.
func Require(ctx context.Context, db *sql.DB, current int, snapshotDir, dbBase string) error {
	_ = snapshotDir
	_ = dbBase
	if current < 1 {
		return fmt.Errorf("sqlmigrate: invalid schema version %d", current)
	}
	var cur int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&cur); err != nil {
		return fmt.Errorf("sqlmigrate: read user_version: %w", err)
	}
	if cur == current {
		return nil
	}
	if cur == 0 {
		return fault.User(fault.Conflict, "err.detail.host.database_schema_version_stamp_recreate_airctl", nil, "database has no schema version stamp; recreate it with this airctl or restore a stamped backup")
	}
	if cur > current {
		return fault.User(fault.Conflict, "err.detail.host.database_schema_newer_binary_schema_upgrade", map[string]string{"schema": fmt.Sprint(cur), "binary": fmt.Sprint(current)}, "database schema %d is newer than binary schema %d; upgrade airctl or restore an earlier backup", cur, current)
	}
	return fault.User(fault.Conflict, "err.detail.host.database_schema_older_binary_schema_recreate", map[string]string{"schema": fmt.Sprint(cur), "binary": fmt.Sprint(current)}, "database schema %d is older than binary schema %d; recreate the database or restore a matching backup (no automatic migration)", cur, current)
}

// Stamp sets PRAGMA user_version inside an existing initialization tx.
func Stamp(tx *sql.Tx, version int) error {
	_, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, version))
	return err
}
