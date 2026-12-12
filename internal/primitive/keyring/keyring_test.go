package keyring

import (
	"bytes"
	"context"
	"os"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func key(v int, b byte) Key { return Key{Version: v, Secret: bytes.Repeat([]byte{b}, 32)} }

func setup(t *testing.T) (string, Policy, *clock) {
	path := t.TempDir() + "/link.key"
	uid, gid := os.Getuid(), os.Getgid()
	if err := Write(path, key(1, 'a'), uid, gid, 0o640); err != nil {
		t.Fatal(err)
	}
	return path, Policy{UID: uint32(uid), GID: int64(gid), Mode: 0o640}, &clock{t: time.Unix(1000, 0)}
}

// After a rotation both versions verify for Grace, then only the new one.
func TestRotationGrace(t *testing.T) {
	path, pol, clk := setup(t)
	r, err := Open(path, pol, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Verify(1, Proof(key(1, 'a'))) || r.Verify(1, Proof(key(1, 'b'))) || r.Verify(2, Proof(key(1, 'a'))) {
		t.Fatal("initial verification")
	}
	if err := Write(path, key(2, 'b'), os.Getuid(), os.Getgid(), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(); err != nil {
		t.Fatal(err)
	}
	if r.Current().Version != 2 || !r.Verify(2, Proof(key(2, 'b'))) || !r.Verify(1, Proof(key(1, 'a'))) {
		t.Fatal("both versions must verify during the grace period")
	}
	if c, p, _ := r.Versions(); c != 2 || p != 1 {
		t.Fatalf("versions %d %d", c, p)
	}
	clk.add(Grace)
	if r.Verify(1, Proof(key(1, 'a'))) || !r.Verify(2, Proof(key(2, 'b'))) {
		t.Fatal("the old version must expire after the grace period")
	}
	// an older version is refused and recorded
	if err := Write(path, key(1, 'c'), os.Getuid(), os.Getgid(), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := r.Reload(); err == nil || r.Current().Version != 2 {
		t.Fatalf("downgrade accepted: %v", err)
	}
	h := r.History()
	if len(h) != 3 || h[1].Version != 2 || h[2].Err == "" {
		t.Fatalf("history %+v", h)
	}
}

// Owner, group and mode are checked on every load.
func TestPolicyRefusesLooseFiles(t *testing.T) {
	path, pol, clk := setup(t)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, pol, clk.now); err == nil {
		t.Fatal("world-readable key accepted")
	}
	_ = os.Chmod(path, 0o600)
	if _, err := Open(path, Policy{UID: pol.UID + 1, GID: -1, Mode: 0o600}, clk.now); err == nil {
		t.Fatal("foreign owner accepted")
	}
	if _, err := Open(path, Policy{UID: pol.UID, GID: pol.GID + 1, Mode: 0o640}, clk.now); err == nil {
		t.Fatal("foreign group accepted")
	}
	link := path + ".link"
	_ = os.Symlink(path, link)
	if _, err := Open(link, Policy{UID: pol.UID, GID: -1, Mode: 0o640}, clk.now); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := Write(path, Key{Version: 3, Secret: []byte("short")}, os.Getuid(), os.Getgid(), 0o600); err == nil {
		t.Fatal("short key written")
	}
}

// An atomic rewrite is noticed through inotify without any call.
func TestWatchPicksUpRotation(t *testing.T) {
	path, pol, _ := setup(t)
	r, err := Open(path, pol, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 8)
	if err := r.Watch(ctx, func(err error) { done <- err }); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, key(2, 'z'), os.Getuid(), os.Getgid(), 0o640); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(5 * time.Second)
	for r.Current().Version != 2 {
		select {
		case <-done:
		case <-deadline:
			t.Fatal("rotation not picked up")
		}
	}
	if v, _ := Peek(path); v != 2 {
		t.Fatalf("peek %d", v)
	}
}

// TestLinkGraceFixed30s: the link key's grace is fixed at 30 seconds (not
// a setting: both ends must agree without a round trip).
func TestLinkGraceFixed30s(t *testing.T) {
	if Grace != 30*time.Second {
		t.Fatalf("link key grace %v", Grace)
	}
}
