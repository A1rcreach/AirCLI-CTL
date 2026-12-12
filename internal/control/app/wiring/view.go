package wiring

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// view narrows the store to the repositories R of one module.
type view[R any] struct {
	store port.Store
	pick  func(port.Tx) R
}

func (v view[R]) Read(ctx context.Context, fn func(R) error) error {
	return v.store.Read(ctx, func(tx port.Tx) error { return fn(v.pick(tx)) })
}

func (v view[R]) Write(ctx context.Context, fn func(R) error) error {
	return v.store.Write(ctx, func(tx port.Tx) error { return fn(v.pick(tx)) })
}

// View gives a module its unit of work over store: transactions that show
// only the repositories pick returns.
func View[R any](store port.Store, pick func(port.Tx) R) port.UnitOfWork[R] {
	return view[R]{store, pick}
}

// AuditRepo picks the audit chain's repository.
func AuditRepo(tx port.Tx) port.AuditRepo { return tx }

// SealedRepo picks the sealed records' repository (master key rotation).
func SealedRepo(tx port.Tx) port.SealedRepo { return tx }
