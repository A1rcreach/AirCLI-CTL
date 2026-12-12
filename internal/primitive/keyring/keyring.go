// Package keyring holds a versioned shared link key that is hot-reloaded
// from its key file. The file is one JSON object {"version":N,"key":"<hex>"}
// written atomically (temporary file + rename); its owner, group and mode
// are checked on every load and a file that fails the check is refused.
// When a higher version appears, the previous key stays valid for a grace
// period (Grace, 30 seconds) so that both ends of a link can pick up the
// new key at their own pace; established connections are never touched.
// The directory is watched with inotify.
package keyring

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/inotify"
)

// Grace is how long the previous key version stays valid after a rotation.
const Grace = 30 * time.Second

// MinKey is the minimum key length in bytes.
const MinKey = 32

// Key is one key version.
type Key struct {
	Version int
	Secret  []byte
}

type file struct {
	Version int    `json:"version"`
	Key     string `json:"key"`
}

// Policy is what the key file must look like: owned by UID, group GID
// (-1: any) and no permission bits outside Mode.
type Policy struct {
	UID  uint32
	GID  int64
	Mode fs.FileMode
}

// Reload is one entry of the hot-reload record.
type Reload struct {
	At      time.Time
	Version int
	Err     string
}

// Ring is a loaded key with its previous version during the grace period.
type Ring struct {
	path   string
	policy Policy
	now    func() time.Time

	mu        sync.Mutex
	cur       Key
	prev      *Key
	prevUntil time.Time
	history   []Reload
}

// Open loads the key file; it fails when the file is missing, malformed or
// fails the policy.
func Open(path string, p Policy, now func() time.Time) (*Ring, error) {
	r := &Ring{path: path, policy: p, now: now}
	k, err := read(path, p)
	if err != nil {
		return nil, err
	}
	r.cur = k
	r.record(Reload{At: now(), Version: k.Version})
	return r, nil
}

func read(path string, p Policy) (Key, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return Key{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return Key{}, fmt.Errorf("key file %s: not a regular file", path)
	case !ok || st.Uid != p.UID:
		return Key{}, fmt.Errorf("key file %s: owner must be uid %d", path, p.UID)
	case p.GID >= 0 && int64(st.Gid) != p.GID:
		return Key{}, fmt.Errorf("key file %s: group must be gid %d", path, p.GID)
	case fi.Mode().Perm()&^p.Mode != 0:
		return Key{}, fmt.Errorf("key file %s: mode %o is wider than %o", path, fi.Mode().Perm(), p.Mode)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Key{}, err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return Key{}, fmt.Errorf("key file %s: malformed", path)
	}
	secret, err := hex.DecodeString(f.Key)
	if err != nil || len(secret) < MinKey || f.Version < 1 {
		return Key{}, fmt.Errorf("key file %s: want version >= 1 and at least %d key bytes", path, MinKey)
	}
	return Key{Version: f.Version, Secret: secret}, nil
}

func (r *Ring) record(e Reload) {
	r.history = append(r.history, e)
	if len(r.history) > 32 {
		r.history = r.history[len(r.history)-32:]
	}
}

// Reload rereads the file. A higher version becomes current and the old
// one stays valid for Grace; the same version is a no-op; a lower version
// or a refused file keeps the current key and is recorded as an error.
func (r *Ring) Reload() error {
	k, err := read(r.path, r.policy)
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	switch {
	case err != nil:
		r.record(Reload{At: now, Version: r.cur.Version, Err: err.Error()})
		return err
	case k.Version == r.cur.Version:
		return nil
	case k.Version < r.cur.Version:
		err := fmt.Errorf("key file %s: version %d is older than %d", r.path, k.Version, r.cur.Version)
		r.record(Reload{At: now, Version: r.cur.Version, Err: err.Error()})
		return err
	}
	old := r.cur
	r.prev, r.prevUntil, r.cur = &old, now.Add(Grace), k
	r.record(Reload{At: now, Version: k.Version})
	return nil
}

// Current is the key a presenting end uses.
func (r *Ring) Current() Key {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cur
}

// Versions reports the current version and the previous one while it is
// still in its grace period (0 otherwise).
func (r *Ring) Versions() (current, previous int, until time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.prev != nil && r.now().Before(r.prevUntil) {
		return r.cur.Version, r.prev.Version, r.prevUntil
	}
	return r.cur.Version, 0, time.Time{}
}

// History is the hot-reload record, oldest first.
func (r *Ring) History() []Reload {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Reload(nil), r.history...)
}

// Proof is what a presenting end sends for a key: the hex of the secret.
func Proof(k Key) string { return hex.EncodeToString(k.Secret) }

// Verify checks a presented version and proof against the current key and,
// during its grace period, the previous one (constant time).
func (r *Ring) Verify(version int, proof string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	match := func(k Key) bool {
		return k.Version == version && subtle.ConstantTimeCompare([]byte(proof), []byte(Proof(k))) == 1
	}
	if match(r.cur) {
		return true
	}
	return r.prev != nil && r.now().Before(r.prevUntil) && match(*r.prev)
}

// Watch reloads on every change of the key file in its directory until ctx
// ends; report receives each reload's error (nil on success).
func (r *Ring) Watch(ctx context.Context, report func(error)) error {
	in, err := inotify.New()
	if err != nil {
		return err
	}
	dir, name := filepath.Dir(r.path), filepath.Base(r.path)
	if _, err := in.Add(dir, inotify.MovedTo|inotify.Create|inotify.Attrib|closeWrite); err != nil {
		in.Close()
		return err
	}
	go func() { <-ctx.Done(); in.Close() }()
	go func() {
		for {
			evs, err := in.Read()
			if err != nil {
				if errors.Is(err, os.ErrClosed) || ctx.Err() != nil {
					return
				}
				if errors.Is(err, syscall.EAGAIN) {
					time.Sleep(100 * time.Millisecond)
					continue
				}
				return
			}
			for _, e := range evs {
				if e.Name == name {
					report(r.Reload())
					break
				}
			}
		}
	}()
	return nil
}

const closeWrite = syscall.IN_CLOSE_WRITE

// Write stores a key atomically: a temporary file in the same directory
// with the final owner and mode, fsynced, then renamed over path.
func Write(path string, k Key, uid, gid int, mode fs.FileMode) error {
	if len(k.Secret) < MinKey || k.Version < 1 {
		return fmt.Errorf("refusing to write a key shorter than %d bytes or without a version", MinKey)
	}
	b, _ := json.Marshal(file{Version: k.Version, Key: hex.EncodeToString(k.Secret)})
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chown(uid, gid); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Peek reads the version in a key file without the policy check (the
// rotating end only needs the next number; the secret is not returned).
func Peek(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, fmt.Errorf("key file %s: malformed", path)
	}
	return f.Version, nil
}
