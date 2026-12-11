package sshkey

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/sshkey"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Sweep removes generated key pairs no stored key accounts for: a crash
// between generation and the journal (or material written outside an
// operation) leaves such orphans. It runs at startup after journal
// recovery, so no operation is open. Each removal is published as
// key.orphan_removed.
func (m *Module) Sweep(ctx context.Context) error {
	if err := m.forgetDeleted(ctx); err != nil {
		return err
	}
	root := m.Env.Layout.Keys()
	users, err := m.Files.List(root)
	if errors.Is(err, fault.NotFound) || isNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, u := range users {
		dir := path.Join(root, u)
		names, err := m.Files.List(dir)
		if err != nil {
			return err
		}
		have := map[string]bool{}
		for _, n := range names {
			have[n] = true
		}
		for _, n := range names {
			if strings.HasSuffix(n, ".pub") {
				if !have[strings.TrimSuffix(n, ".pub")] {
					if err := m.orphan(ctx, u, path.Join(dir, n)); err != nil {
						return err
					}
				}
				continue
			}
			known, err := m.recorded(ctx, u, path.Join(dir, n+".pub"))
			if err != nil {
				return err
			}
			if known {
				continue
			}
			for _, p := range []string{path.Join(dir, n), path.Join(dir, n+".pub")} {
				if have[path.Base(p)] {
					if err := m.orphan(ctx, u, p); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// recorded reports whether the public half names a stored key of user.
func (m *Module) recorded(ctx context.Context, user, pub string) (bool, error) {
	b, _, err := m.Files.ReadFile(pub, 16<<10)
	if err != nil {
		return false, nil // no readable public half: nothing can reference it
	}
	k, err := sshkey.ParseSingle(string(b))
	if err != nil {
		return false, nil
	}
	found := false
	err = m.Store.Read(ctx, func(tx Repo) error {
		_, err := tx.GetKey(user, k.Fingerprint)
		if errors.Is(err, fault.NotFound) {
			return nil
		}
		found = err == nil
		return err
	})
	return found, err
}

func (m *Module) orphan(ctx context.Context, user, p string) error {
	if err := m.Files.Remove(p); err != nil && !isNotExist(err) {
		return err
	}
	if m.Env.Events != nil {
		m.Env.Events.Publish(ctx, "sshkey.orphan_removed", user, path.Base(p))
	}
	return nil
}

func isNotExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, fault.NotFound)
}

// forgetDeleted drops the key records of users that no longer exist. The
// user.deleted event does this as it happens; a user deletion committed
// by crash recovery publishes no event, so the startup sweep catches up.
func (m *Module) forgetDeleted(ctx context.Context) error {
	return m.Store.Write(ctx, func(r Repo) error {
		recs, err := r.ListKeys("")
		if err != nil {
			return err
		}
		gone := map[string]bool{}
		for _, k := range recs {
			if _, err := m.Directory.User(k.User); errors.Is(err, fault.NotFound) {
				gone[k.User] = true
			}
		}
		for u := range gone {
			if err := r.DeleteKeys(u); err != nil {
				return err
			}
		}
		return nil
	})
}
