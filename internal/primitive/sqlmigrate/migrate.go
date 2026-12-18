// Package sqlmigrate provides forward-only SQLite schema migration using
// PRAGMA user_version, with pre-migration hot snapshots (VACUUM INTO)
// and fail-fast protection against downgrades.
package sqlmigrate

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Migration is one ordered forward schema step.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

// Apply checks PRAGMA user_version against target and executes any pending
// migrations in ascending version order. If cur > target, Apply refuses to
// open the database (fail-fast). If cur < target and snapshotDir is non-empty,
// it writes a consistent backup before applying migrations.
func Apply(ctx context.Context, db *sql.DB, target int, migrations []Migration, snapshotPath string) error {
	var cur int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&cur); err != nil {
		return fmt.Errorf("sqlmigrate: read user_version: %w", err)
	}
	if cur == target {
		return nil
	}
	if cur > target {
		return fault.New(fault.Conflict, "database schema version %d is newer than binary schema version %d; upgrade airctl or restore an earlier backup", cur, target)
	}
	if snapshotPath != "" {
		if err := os.MkdirAll(filepath.Dir(snapshotPath), 0o700); err != nil {
			return fmt.Errorf("sqlmigrate: prepare snapshot dir: %w", err)
		}
		if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, snapshotPath); err != nil {
			return fmt.Errorf("sqlmigrate: pre-migration snapshot %s: %w", snapshotPath, err)
		}
		_ = os.Chmod(snapshotPath, 0o600)
	}
	for _, m := range migrations {
		if m.Version <= cur || m.Version > target {
			continue
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("sqlmigrate: begin step %d (%s): %w", m.Version, m.Name, err)
		}
		if m.SQL != "" {
			if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("sqlmigrate: step %d (%s): %w", m.Version, m.Name, err)
			}
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, m.Version)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("sqlmigrate: set user_version %d: %w", m.Version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("sqlmigrate: commit step %d (%s): %w", m.Version, m.Name, err)
		}
		cur = m.Version
	}
	if cur != target {
		if _, err := db.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, target)); err != nil {
			return fmt.Errorf("sqlmigrate: stamp user_version %d: %w", target, err)
		}
	}
	return nil
}

// Stamp sets PRAGMA user_version inside an existing initialization tx.
func Stamp(tx *sql.Tx, version int) error {
	_, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, version))
	return err
}
