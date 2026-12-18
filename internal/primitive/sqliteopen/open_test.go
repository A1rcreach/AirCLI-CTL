package sqliteopen

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenWALAndAtomicSnapshot(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test#1.db")
	w, err := OpenWriter(dbPath)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	defer w.Close()
	if _, err := w.Exec(`CREATE TABLE kv(k TEXT PRIMARY KEY, val TEXT); INSERT INTO kv VALUES('a','1')`); err != nil {
		t.Fatal(err)
	}
	r, err := OpenReader(dbPath, w)
	if err != nil {
		t.Fatalf("OpenReader: %v", err)
	}
	defer r.Close()

	tx, err := BeginRetry(context.Background(), r, nil)
	if err != nil {
		t.Fatalf("BeginRetry: %v", err)
	}
	var got string
	if err := tx.QueryRow(`SELECT val FROM kv WHERE k='a'`).Scan(&got); err != nil || got != "1" {
		t.Fatalf("read=%q err=%v", got, err)
	}
	_ = tx.Rollback()

	snap := filepath.Join(dir, "snaps", "out.db")
	// Snapshot twice to the same path: atomic rename must succeed cleanly.
	for range 2 {
		if err := Snapshot(context.Background(), w, snap); err != nil {
			t.Fatalf("Snapshot: %v", err)
		}
		st, err := os.Stat(snap)
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("snapshot mode=%v err=%v", st.Mode(), err)
		}
	}
}
