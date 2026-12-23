package sqlite

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func openScanTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	s, err := Open(filepath.Join(dir, "scan.db"), "mk-test")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if _, err := s.db.Exec("CREATE TABLE scan_items (id INTEGER PRIMARY KEY, name TEXT, score REAL, count INTEGER)"); err != nil {
		t.Fatalf("create table: %v", err)
	}
	return s.db
}

func TestQuerySeqEarlyBreakAndQueryAll(t *testing.T) {
	db := openScanTestDB(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	for i := 1; i <= 5; i++ {
		if _, err := tx.Exec("INSERT INTO scan_items(id, name) VALUES(?, ?)", i, "item"); err != nil {
			t.Fatal(err)
		}
	}

	// Early break must close rows cleanly so subsequent queries on the same tx succeed.
	var seen []int64
	for id, err := range querySeq(tx, scanScalar[int64], "SELECT id FROM scan_items ORDER BY id ASC") {
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		seen = append(seen, id)
		if len(seen) == 2 {
			break
		}
	}
	if len(seen) != 2 || seen[0] != 1 || seen[1] != 2 {
		t.Fatalf("early break seen=%v want [1 2]", seen)
	}

	all, err := queryAll(tx, scanScalar[int64], "SELECT id FROM scan_items ORDER BY id ASC")
	if err != nil {
		t.Fatalf("queryAll: %v", err)
	}
	if len(all) != 5 {
		t.Fatalf("queryAll len=%d want 5", len(all))
	}
}

func TestQueryOneNoRowsAndRealError(t *testing.T) {
	db := openScanTestDB(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	got, ok, err := queryOne(tx, scanScalar[string], "SELECT name FROM scan_items WHERE id=999")
	if err != nil || ok || got != "" {
		t.Fatalf("missing row got=(%q, %v, %v) want (\"\", false, nil)", got, ok, err)
	}

	if _, err := tx.Exec("INSERT INTO scan_items(id, name) VALUES(1, 'alpha')"); err != nil {
		t.Fatal(err)
	}
	got, ok, err = queryOne(tx, scanScalar[string], "SELECT name FROM scan_items WHERE id=1")
	if err != nil || !ok || got != "alpha" {
		t.Fatalf("existing row got=(%q, %v, %v) want (\"alpha\", true, nil)", got, ok, err)
	}

	// Real SQL error must be returned, not masked as !ok.
	_, ok, err = queryOne(tx, scanScalar[string], "SELECT nonexistent FROM scan_items WHERE id=1")
	if err == nil || ok {
		t.Fatalf("expected SQL error, got ok=%v err=%v", ok, err)
	}
}

func TestNullValAndPtrOfRoundTrip(t *testing.T) {
	db := openScanTestDB(t)
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()

	name := "hello"
	score := 3.5
	count := int64(42)

	if _, err := tx.Exec("INSERT INTO scan_items(id, name, score, count) VALUES(1, ?, ?, ?)",
		nullVal(&name), nullVal(&score), nullVal(&count)); err != nil {
		t.Fatalf("insert non-null: %v", err)
	}
	if _, err := tx.Exec("INSERT INTO scan_items(id, name, score, count) VALUES(2, ?, ?, ?)",
		nullVal[string](nil), nullVal[float64](nil), nullVal[int64](nil)); err != nil {
		t.Fatalf("insert null: %v", err)
	}

	type row struct {
		name  *string
		score *float64
		count *int64
	}
	scanRow := func(r rowScanner) (row, error) {
		var n sql.Null[string]
		var s sql.Null[float64]
		var c sql.Null[int64]
		if err := r.Scan(&n, &s, &c); err != nil {
			return row{}, err
		}
		return row{name: ptrOf(n), score: ptrOf(s), count: ptrOf(c)}, nil
	}

	r1, ok, err := queryOne(tx, scanRow, "SELECT name, score, count FROM scan_items WHERE id=1")
	if err != nil || !ok {
		t.Fatalf("r1: ok=%v err=%v", ok, err)
	}
	if r1.name == nil || *r1.name != "hello" || r1.score == nil || *r1.score != 3.5 || r1.count == nil || *r1.count != 42 {
		t.Fatalf("r1 mismatch: %+v", r1)
	}

	r2, ok, err := queryOne(tx, scanRow, "SELECT name, score, count FROM scan_items WHERE id=2")
	if err != nil || !ok {
		t.Fatalf("r2: ok=%v err=%v", ok, err)
	}
	if r2.name != nil || r2.score != nil || r2.count != nil {
		t.Fatalf("r2 expected all nil, got %+v", r2)
	}
}
