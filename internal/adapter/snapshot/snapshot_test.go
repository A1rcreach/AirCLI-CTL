package snapshot

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreTakeUniqueIDsAndAtomicFailureCleanup(t *testing.T) {
	base := t.TempDir()
	snapDir := filepath.Join(base, "snapshots")
	f1 := filepath.Join(base, "cfg.json")
	if err := os.WriteFile(f1, []byte(`{"v":1}`), 0o600); err != nil {
		t.Fatal(err)
	}

	st := &Store{Dir: snapDir}
	now := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)

	// Same second + same version must produce distinct collision-free IDs.
	m1, err := st.Take("v1.0.0", now, []string{f1}, nil, nil)
	if err != nil {
		t.Fatalf("first take: %v", err)
	}
	m2, err := st.Take("v1.0.0", now, []string{f1}, nil, nil)
	if err != nil {
		t.Fatalf("second take: %v", err)
	}
	if m1.ID == m2.ID {
		t.Fatalf("expected unique snapshot IDs in same second, got %q", m1.ID)
	}

	// Failed take (passing a regular file as a directory) must clean up its
	// staging dir and must NOT poison Load("").
	if _, err := st.Take("v1.0.1", now.Add(time.Second), nil, []string{f1}, nil); err == nil {
		t.Fatal("expected error when regular file is passed in dirs")
	}
	entries, err := os.ReadDir(snapDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name()[0] == '.' {
			t.Fatalf("leftover staging entry after failed Take: %s", e.Name())
		}
	}
	latest, err := st.Load("")
	if err != nil {
		t.Fatalf("Load empty poisoned after failed Take: %v", err)
	}
	if latest.ID != m2.ID {
		t.Fatalf("expected latest=%q, got %q", m2.ID, latest.ID)
	}
}
