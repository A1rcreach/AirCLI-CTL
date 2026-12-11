package service

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Redeliver re-renders an installed service under op with the given
// secret files (secret name → file) and restarts it if it runs, so it
// reads the new credential. Undo steps put the previous artifact back
// and restart the service on it. The returned function updates the
// record inside op's commit (nil when the service is not installed).
func (m *Module) Redeliver(ctx context.Context, op *journal.Op, name string, override map[string]string) (journal.Change, error) {
	none := journal.Change{}
	rec, _, err := m.load(ctx, name)
	if err != nil {
		return none, err
	}
	if !rec.Installed || rec.Origin == svc.OriginRegistered {
		return none, nil
	}
	s := rec.Spec
	b, err := m.backend(rec)
	if err != nil {
		return none, err
	}
	opts, err := m.renderOptions(ctx, s, override)
	if err != nil {
		return none, err
	}
	art, err := b.Render(s, opts)
	if err != nil {
		return none, err
	}
	before, err := b.Observe(ctx, s)
	if err != nil {
		return none, err
	}
	cur, err := currentArtifact(ctx, b, art.Name)
	if err != nil {
		return none, err
	}
	restore, err := backupArtifact(op, s.Backend, art.Name, cur)
	if err != nil {
		return none, err
	}
	// undo (last registered first): old artifact back, then restart on it
	var undo []journal.Step
	if before.Active() {
		undo = append(undo, step(undoRestart, s))
	}
	if err := op.Undo(ctx, append(undo, restore)...); err != nil {
		return none, err
	}
	if err := b.Install(ctx, art); err != nil {
		return none, err
	}
	if before.Active() {
		if _, err := b.Restart(ctx, art.Name); err != nil {
			return none, err
		}
		after, err := b.Observe(ctx, s)
		if err != nil {
			return none, err
		}
		if after.ActiveState != "active" && after.ActiveState != "activating" {
			return none, fault.New(fault.Unit, "unit %s is %s/%s after the credential was redelivered", art.Name, after.ActiveState, after.SubState)
		}
	}
	return m.Journal.Change(func(tx Repo) error {
		cur, err := tx.GetService(name)
		if err != nil {
			return err
		}
		if cur.Revision != rec.Revision {
			return fmt.Errorf("%w: service %s changed during the rotation", fault.Conflict, name)
		}
		cur.ArtifactDigest = art.Digest
		cur.UpdatedAt = m.Env.Now().Unix()
		return tx.PutService(cur, cur.Revision)
	}), nil
}
