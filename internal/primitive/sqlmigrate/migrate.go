// Package sqlmigrate provides forward-only SQLite schema migration using
// PRAGMA user_version, with versioned pre-migration hot snapshots (VACUUM INTO),
// strict sequence validation, and fail-fast downgrade protection.
package sqlmigrate

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

var snapSeq atomic.Uint64

// Migration is one ordered forward schema step.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

func validateMigrations(target int, migrations []Migration) error {
	if target < 1 {
		return fmt.Errorf("sqlmigrate: invalid target schema %d", target)
	}
	prev := 0
	for _, m := range migrations {
		if m.Version <= prev {
			return fmt.Errorf("sqlmigrate: migrations must be strictly ascending and unique (got %d after %d)", m.Version, prev)
		}
		prev = m.Version
	}
	if prev != target {
		return fmt.Errorf("sqlmigrate: highest migration (%d) does not match target (%d)", prev, target)
	}
	return nil
}

// Apply validates migrations, checks PRAGMA user_version against target, writes
// a unique versioned 0600 hot snapshot into snapshotDir when upgrading, and
// executes pending migrations in ascending order.
func Apply(ctx context.Context, db *sql.DB, target int, migrations []Migration, snapshotDir, dbBase string) error {
	if err := validateMigrations(target, migrations); err != nil {
		return err
	}
	var cur int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&cur); err != nil {
		return fmt.Errorf("sqlmigrate: read user_version: %w", err)
	}
	if cur == target {
		return nil
	}
	if cur > target {
		return fault.New(fault.Conflict, "database schema %d is newer than binary schema %d; upgrade airctl or restore an earlier backup", cur, target)
	}
	if snapshotDir != "" {
		if err := os.MkdirAll(snapshotDir, 0o700); err != nil {
			return fmt.Errorf("sqlmigrate: prepare snapshot dir: %w", err)
		}
		if dbBase == "" {
			dbBase = "db"
		}
		snapName := fmt.Sprintf("%s.from-%d-to-%d.%d.%d.db", dbBase, cur, target, os.Getpid(), snapSeq.Add(1))
		snapPath := filepath.Join(snapshotDir, snapName)
		tmpPath := snapPath + ".tmp"
		_ = os.Remove(tmpPath)
		if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, tmpPath); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("sqlmigrate: pre-migration snapshot %s: %w", snapPath, err)
		}
		if err := os.Chmod(tmpPath, 0o600); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("sqlmigrate: chmod snapshot %s: %w", snapPath, err)
		}
		if err := os.Rename(tmpPath, snapPath); err != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("sqlmigrate: finalize snapshot %s: %w", snapPath, err)
		}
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
		return fmt.Errorf("sqlmigrate: schema ended at %d, want %d", cur, target)
	}
	return nil
}

// Stamp sets PRAGMA user_version inside an existing initialization tx.
func Stamp(tx *sql.Tx, version int) error {
	_, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, version))
	return err
}
