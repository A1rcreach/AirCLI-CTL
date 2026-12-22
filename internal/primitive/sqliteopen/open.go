// Package sqliteopen provides the shared SQLite WAL connection-pool opener,
// busy-retry transaction helper, and atomic 0600 snapshot helper used by
// both the host and control SQLite adapters.
package sqliteopen

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	driver "modernc.org/sqlite"
)

var snapSeq atomic.Uint64

// IsMemory reports whether path refers to an in-memory SQLite database.
func IsMemory(path string) bool {
	return path == ":memory:" ||
		strings.HasPrefix(path, "file::memory:") ||
		strings.Contains(path, "mode=memory")
}

func escapeFilePath(path string) string {
	// Preserve path separators while escaping URI-significant characters (?, #, %).
	u := url.URL{Path: path}
	return u.EscapedPath()
}

// OpenWriter opens the single-writer WAL connection pool for path.
func OpenWriter(path string) (*sql.DB, error) {
	var dsn string
	if IsMemory(path) {
		base := path
		if !strings.HasPrefix(base, "file:") {
			base = "file:" + base
		}
		sep := "?"
		if strings.Contains(base, "?") {
			sep = "&"
		}
		dsn = base + sep + "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=recursive_triggers(1)&_txlock=immediate"
	} else {
		dsn = "file:" + escapeFilePath(path) + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=recursive_triggers(1)&_pragma=synchronous(NORMAL)&_txlock=immediate"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// OpenReader opens the concurrent read-only WAL connection pool for path.
// For in-memory databases, it returns writer directly so reads observe the
// same in-memory instance.
func OpenReader(path string, writer *sql.DB) (*sql.DB, error) {
	if IsMemory(path) {
		return writer, nil
	}
	dsn := "file:" + escapeFilePath(path) + "?mode=ro&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=recursive_triggers(1)&_pragma=query_only(1)"
	ro, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	n := max(4, runtime.NumCPU())
	ro.SetMaxOpenConns(n)
	ro.SetMaxIdleConns(n)
	if err := ro.Ping(); err != nil {
		_ = ro.Close()
		return nil, err
	}
	return ro, nil
}

// IsBusy reports SQLITE_BUSY (5) or SQLITE_LOCKED (6) for any extended code.
func IsBusy(err error) bool {
	var se *driver.Error
	if !errors.As(err, &se) {
		return false
	}
	c := se.Code() & 0xff
	return c == 5 || c == 6
}

// BeginRetry starts a SQLite transaction, retrying transient BUSY/LOCKED errors
// with bounded exponential backoff. Only BeginTx is retried; caller fn never runs twice.
func BeginRetry(ctx context.Context, db *sql.DB, opts *sql.TxOptions) (*sql.Tx, error) {
	delay := 50 * time.Millisecond
	const maxDelay = 500 * time.Millisecond
	const maxAttempts = 5
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		tx, err := db.BeginTx(ctx, opts)
		if err == nil {
			return tx, nil
		}
		lastErr = err
		if !IsBusy(err) || attempt == maxAttempts-1 {
			return nil, err
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
		delay *= 2
		if delay > maxDelay {
			delay = maxDelay
		}
	}
	return nil, lastErr
}

// Snapshot writes a consistent hot copy of db to dst via VACUUM INTO using a
// unique temp file, enforces 0600 permissions (failing closed), and atomically
// renames it into place.
func Snapshot(ctx context.Context, db *sql.DB, dst string) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("snapshot dir %s: %w", dir, err)
	}
	tmp := fmt.Sprintf("%s.tmp-%d-%d", dst, os.Getpid(), snapSeq.Add(1))
	_ = os.Remove(tmp)
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("vacuum into %s: %w", dst, err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod snapshot %s: %w", dst, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename snapshot %s: %w", dst, err)
	}
	return nil
}
