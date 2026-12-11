package service

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Redeliver re-renders an installed service under op with the given
// secret files (secret name → file) and restarts it if it runs, so it
// reads the new credential. Undo steps put the previous artifact back
// and restart the service on it. The returned function updates the
// record inside op's commit (nil when the service is not installed).
func (m *Module) Redeliver(ctx context.Context, op *journal.Op, name string, override map[string]string) (func(port.Tx) error, error) {
	rec, _, err := m.load(ctx, name)
	if err != nil {
		return nil, err
	}
	if !rec.Installed || rec.Origin == svc.OriginRegistered {
		return nil, nil
	}
	s := rec.Spec
	b, err := m.backend(rec)
	if err != nil {
		return nil, err
	}
	opts, err := m.renderOptions(ctx, s, override)
	if err != nil {
		return nil, err
	}
	art, err := b.Render(s, opts)
	if err != nil {
		return nil, err
	}
	before, err := b.Observe(ctx, s)
	if err != nil {
		return nil, err
	}
	cur, err := currentArtifact(ctx, b, art.Name)
	if err != nil {
		return nil, err
	}
	restore, err := op.BackupArtifact(s.Backend, art.Name, cur)
	if err != nil {
		return nil, err
	}
	// undo (last registered first): old artifact back, then restart on it
	var undo []journal.Step
	if before.Active() {
		undo = append(undo, step(journal.ServiceRestart, s))
	}
	if err := op.Undo(ctx, append(undo, restore)...); err != nil {
		return nil, err
	}
	if err := b.Install(ctx, art); err != nil {
		return nil, err
	}
	if before.Active() {
		if _, err := b.Restart(ctx, art.Name); err != nil {
			return nil, err
		}
		after, err := b.Observe(ctx, s)
		if err != nil {
			return nil, err
		}
		if after.ActiveState != "active" && after.ActiveState != "activating" {
			return nil, kit.Errorf(api.CodeUnit, "unit %s is %s/%s after the credential was redelivered", art.Name, after.ActiveState, after.SubState)
		}
	}
	return func(tx port.Tx) error {
		cur, err := tx.GetService(name)
		if err != nil {
			return err
		}
		if cur.Revision != rec.Revision {
			return fmt.Errorf("%w: service %s changed during the rotation", port.ErrConflict, name)
		}
		cur.ArtifactDigest = art.Digest
		cur.UpdatedAt = m.Env.Now().Unix()
		return tx.PutService(cur, cur.Revision)
	}, nil
}
