// Package feed reads the daemon's event log into the control plane: a
// notification draft becomes an inbox notification, a deleted host user
// unbinds its accounts. How far it has read is kept in ctl.db
// (event_cursor), so a restart neither loses nor repeats an event.
package feed

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Stream is the cursor name of the daemon's event log.
const Stream = "daemon.events"

// Event kinds the reader acts on; every other event only moves the cursor.
const (
	KindDraft       = "notify.draft"
	KindUserDeleted = "user.deleted"
)

// batch is how many events one pass reads at most.
const batch = 500

// Source reads the daemon's event log after a sequence.
type Source interface {
	Events(ctx context.Context, since int64, limit int) ([]api.Event, error)
}

// Notifier stores a notification draft (control/app/notify).
type Notifier interface {
	Notify(ctx context.Context, d dn.Draft)
}

// Accounts unbinds the accounts of a deleted host user (control/app/identity).
type Accounts interface {
	HostUserDeleted(ctx context.Context, name string) error
}

// Reader is the event reader.
type Reader struct {
	Source   Source
	Store    port.UnitOfWork[port.CursorRepo]
	Notify   Notifier
	Accounts Accounts
	Clock    port.Clock
	Log      *slog.Logger
}

// Pass reads every event after the cursor (in batches) and acts on it; the
// cursor moves only past events that were handled.
func (r *Reader) Pass(ctx context.Context) error {
	for {
		var since int64
		if err := r.Store.Read(ctx, func(c port.CursorRepo) error { var err error; since, err = c.Cursor(Stream); return err }); err != nil {
			return err
		}
		evs, err := r.Source.Events(ctx, since, batch)
		if err != nil {
			return err
		}
		if len(evs) == 0 {
			return nil
		}
		last := since
		for _, e := range evs {
			if err := r.handle(ctx, e); err != nil {
				r.save(ctx, last)
				return err
			}
			last = e.Seq
		}
		if err := r.save(ctx, last); err != nil {
			return err
		}
		if len(evs) < batch {
			return nil
		}
	}
}

func (r *Reader) save(ctx context.Context, seq int64) error {
	return r.Store.Write(ctx, func(c port.CursorRepo) error { return c.PutCursor(Stream, seq, r.Clock.Now().Unix()) })
}

func (r *Reader) handle(ctx context.Context, e api.Event) error {
	switch e.Kind {
	case KindDraft:
		var d dn.Draft
		if err := json.Unmarshal([]byte(e.Data), &d); err != nil {
			// a malformed draft is skipped, not retried forever
			r.log().Error("notification draft unreadable", "seq", e.Seq, "err", err)
			return nil
		}
		r.Notify.Notify(ctx, d)
	case KindUserDeleted:
		return r.Accounts.HostUserDeleted(ctx, e.Subject)
	}
	return nil
}

func (r *Reader) log() *slog.Logger {
	if r.Log == nil {
		return slog.Default()
	}
	return r.Log
}

// Run passes every interval until ctx ends; a failed pass (the daemon is
// unavailable) is logged and retried at the next tick.
func (r *Reader) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := r.Pass(ctx); err != nil && ctx.Err() == nil {
			r.log().Warn("daemon events", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
