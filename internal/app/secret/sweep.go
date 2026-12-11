package secret

import (
	"context"
	"path"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Sweep removes encrypted files no stored version accounts for (a crash
// after a delete or prune commit, or material written outside an
// operation). It runs at startup, after journal recovery, so no
// operation is open. Each removal is published as secret.orphan_removed.
func (m *Module) Sweep(ctx context.Context) error {
	keep := map[string]bool{}
	err := m.Store.Read(ctx, func(tx port.Tx) error {
		all, err := tx.ListSecrets()
		if err != nil {
			return err
		}
		for _, s := range all {
			vs, err := tx.ListVersions(s.Name)
			if err != nil {
				return err
			}
			for _, v := range vs {
				if v.State != port.SecretRetired {
					keep[v.Path] = true
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return m.sweepDir(ctx, m.Env.Layout.Secrets(), 0, keep)
}

// sweepDir walks <secrets>/<a>[/<b>] (names have at most one "/").
func (m *Module) sweepDir(ctx context.Context, dir string, depth int, keep map[string]bool) error {
	names, err := m.Files.List(dir)
	if err != nil {
		return err
	}
	for _, n := range names {
		p := path.Join(dir, n)
		fi, err := m.Files.Stat(p)
		if err != nil {
			return err
		}
		switch {
		case fi.IsDir && depth < 2:
			if err := m.sweepDir(ctx, p, depth+1, keep); err != nil {
				return err
			}
			_ = m.Files.RemoveEmptyDir(p) // only succeeds when nothing is kept below

		case !fi.IsDir && !keep[p] && depth > 0:
			if err := m.Files.Remove(p); err != nil {
				return err
			}
			m.publish(ctx, "secret.orphan_removed", strings.TrimPrefix(p, m.Env.Layout.Secrets()+"/"), "no stored version references this file")
		}
	}
	return nil
}
