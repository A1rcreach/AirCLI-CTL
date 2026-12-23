package backup

import (
	"context"
	"fmt"

	dbackup "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/backup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// ErrSpokeLocalTarget is returned whenever Hub-side code attempts to open a
// filesystem+direct target that belongs to a remote Spoke (or has no proven
// Hub-local binding).
var ErrSpokeLocalTarget = fault.New(fault.Conflict, "backup target resides on a remote spoke filesystem and cannot be accessed from hub")

// hubAccessScope is a sealed interface enumerating the only contexts under
// which the Hub is permitted to authorize opening a backup target's BlobStore.
type hubAccessScope interface {
	sealHubAccessScope()
}

// scopeHubSelf authorizes Hub self-backup and Hub-local service backup/restore.
type scopeHubSelf struct{}

func (scopeHubSelf) sealHubAccessScope() {}

// scopeHubRelay authorizes Hub-relayed Spoke uploads, rollbacks, and restores.
// It rejects filesystem+direct targets unconditionally.
type scopeHubRelay struct{}

func (scopeHubRelay) sealHubAccessScope() {}

// scopePolicy authorizes maintenance/verification/deletion scoped to a single policy.
type scopePolicy struct {
	pol dbackup.Policy
}

func (scopePolicy) sealHubAccessScope() {}

// scopeProbe authorizes target-level operations (probe, incomplete upload GC)
// given all policies currently bound to the target. A filesystem+direct target
// requires at least one bound policy and every bound policy must be Hub-local.
type scopeProbe struct {
	bound []dbackup.Policy
}

func (scopeProbe) sealHubAccessScope() {}

// hubTargetCap is an unexported capability token proving that tg has been
// verified as Hub-accessible under an explicit hubAccessScope. Because all
// fields are unexported and openTargetStore only accepts hubTargetCap, no call
// site in package backup can bypass locality enforcement.
type hubTargetCap struct {
	tg dbackup.Target
}

func (m *Module) hubNodeID() string {
	if m.LocalNodeID != nil {
		return m.LocalNodeID()
	}
	return ""
}

func (m *Module) authorizeHubTarget(tg dbackup.Target, scope hubAccessScope) (hubTargetCap, error) {
	hubID := m.hubNodeID()
	switch s := scope.(type) {
	case scopeHubSelf:
		hubPol := dbackup.Policy{SourceKind: dbackup.SourceHubControl}
		if dbackup.ResolveTargetLocality(tg, &hubPol, hubID) == dbackup.LocalitySpokeLocal {
			return hubTargetCap{}, ErrSpokeLocalTarget
		}
		return hubTargetCap{tg: tg}, nil

	case scopeHubRelay:
		if tg.Kind == dbackup.TargetFilesystem && tg.TransferMode != dbackup.TransferHubRelay {
			return hubTargetCap{}, ErrSpokeLocalTarget
		}
		return hubTargetCap{tg: tg}, nil

	case scopePolicy:
		if dbackup.ResolveTargetLocality(tg, &s.pol, hubID) == dbackup.LocalitySpokeLocal {
			return hubTargetCap{}, ErrSpokeLocalTarget
		}
		return hubTargetCap{tg: tg}, nil

	case scopeProbe:
		if tg.Kind == dbackup.TargetFilesystem && tg.TransferMode != dbackup.TransferHubRelay {
			if len(s.bound) == 0 {
				return hubTargetCap{}, ErrSpokeLocalTarget
			}
			for i := range s.bound {
				if dbackup.ResolveTargetLocality(tg, &s.bound[i], hubID) == dbackup.LocalitySpokeLocal {
					return hubTargetCap{}, ErrSpokeLocalTarget
				}
			}
			return hubTargetCap{tg: tg}, nil
		}
		return hubTargetCap{tg: tg}, nil

	default:
		return hubTargetCap{}, ErrSpokeLocalTarget
	}
}

func (m *Module) openTargetStore(ctx context.Context, cap hubTargetCap) (port.BlobStore, error) {
	tg := cap.tg
	var sec []byte
	if tg.Kind != dbackup.TargetFilesystem {
		if len(tg.SecretSealed) == 0 {
			return nil, fmt.Errorf("%w: target %q missing sealed secret", port.ErrBlobPermanent, tg.Name)
		}
		var err error
		sec, err = m.Sealer.Open(port.Binding{Table: "backup_targets", Row: tg.ID, Purpose: "backup-target-secret"}, tg.SecretSealed)
		if err != nil {
			return nil, fmt.Errorf("%w: open target secret: %v", port.ErrBlobPermanent, err)
		}
		defer clear(sec)
	}
	return m.Blobs.Open(ctx, tg, sec)
}
