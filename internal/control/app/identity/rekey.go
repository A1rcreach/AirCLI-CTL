package identity

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// MasterKey is a loaded master key: it seals and opens, and its ID (a
// value derived from the key) tells which key sealed ctl.db's rows.
type MasterKey interface {
	port.Sealer
	ID() string
}

// AuditLog appends to the control service's audit chain.
type AuditLog interface {
	Append(ctx context.Context, r audit.Record) (int64, error)
}

// MasterKeys settles the master key at the control service's start.
type MasterKeys struct {
	Store port.UnitOfWork[port.SealedRepo]
	Audit AuditLog
	IDs   ids.IDs
	// Current is the key of ctl-master, Next that of ctl-master-next
	// (nil outside a rotation).
	Current, Next MasterKey
}

// OpReseal is the audit op of the reseal at start.
const OpReseal = "system.control.rekey.reseal"

// Open returns the key the service seals with and whether the rotation
// still needs its promotion (system.control.rekey.promote):
//
//   - no next key: the recorded key must be the current one, or the start
//     is refused (ctl.db sealed under another key);
//   - a next key and rows under the current key: every registered sealed
//     row is opened with the current key and sealed with the next one, and
//     the next key's ID recorded, in one write transaction between an
//     audit intent and result (fail-closed: no intent, no reseal);
//   - a next key and rows under it already: only the promotion is left.
func (m *MasterKeys) Open(ctx context.Context) (port.Sealer, bool, error) {
	var recorded string
	if err := m.Store.Read(ctx, func(r port.SealedRepo) (err error) { recorded, err = r.MasterKeyID(); return }); err != nil {
		return nil, false, err
	}
	cur := m.Current
	switch {
	case m.Next == nil && recorded == cur.ID():
		return cur, false, nil
	case m.Next != nil && recorded == m.Next.ID():
		return m.Next, true, nil
	case m.Next != nil && recorded == cur.ID():
		return m.reseal(ctx)
	}
	return nil, false, fmt.Errorf("master key: ctl.db is sealed under key %s, the unit loads %s; the records cannot be opened", recorded, cur.ID())
}

// reseal moves every sealed row from the current key to the next one.
func (m *MasterKeys) reseal(ctx context.Context) (port.Sealer, bool, error) {
	req := m.IDs.New()
	base := audit.Record{RequestID: req, Account: "control-service", Via: "system", Op: OpReseal}
	in := base
	in.Phase, in.Decision, in.Rule, in.Detail, in.ReasonCode = audit.Intent, "allow", "internal/startup", "master key rotation: reseal every sealed row under the next key", "rekey"
	if _, err := m.Audit.Append(ctx, in); err != nil {
		return nil, false, fmt.Errorf("master key: reseal refused, its audit intent was not written: %w", err)
	}
	err := m.Store.Write(ctx, func(r port.SealedRepo) error {
		return ResealAll(r, m.Current, m.Next, m.Next.ID())
	})
	out := base
	out.Phase, out.Outcome = audit.Result, "ok"
	if err != nil {
		out.Outcome, out.Code = "error", string(api.CodeInternal)
	}
	if _, aerr := m.Audit.Append(ctx, out); aerr != nil {
		return nil, false, fmt.Errorf("master key: the reseal's audit result was not written: %w", aerr)
	}
	if err != nil {
		return nil, false, fmt.Errorf("master key: reseal: %w", err)
	}
	return m.Next, true, nil
}

// ResealAll re-encrypts every registered sealed column in r from current to
// next and updates meta.master_key_id to nextID. Shared by startup key
// rotation and offline restore-hub.
func ResealAll(r port.SealedRepo, current, next port.Sealer, nextID string) error {
	recs, err := r.SealedRecords()
	if err != nil {
		return err
	}
	for _, rec := range recs {
		plain, err := current.Open(rec.Binding, rec.Sealed)
		if err != nil {
			return err
		}
		rec.Sealed, err = next.Seal(rec.Binding, plain)
		clear(plain)
		if err != nil {
			return err
		}
		if err := r.PutSealed(rec); err != nil {
			return err
		}
	}
	return r.PutMasterKeyID(nextID)
}
