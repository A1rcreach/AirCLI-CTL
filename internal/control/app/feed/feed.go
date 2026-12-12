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

// Source reads the daemon's outbox after a sequence (events.fetch),
// waiting up to wait for a first event.
type Source interface {
	Events(ctx context.Context, since int64, limit int, wait time.Duration) ([]api.Event, error)
}

// Repo is what the reader writes in one transaction: the copied events
// and the cursor past them.
type Repo interface {
	port.CursorRepo
	port.EventRepo
}

// Follow wakes the followers of the merged stream (control/app/events).
type Follow interface{ Notify() }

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
	Store    port.UnitOfWork[Repo]
	Follow   Follow
	Notify   Notifier
	Accounts Accounts
	Clock    port.Clock
	Log      *slog.Logger
}

// Pass reads every event after the cursor (in batches; the first fetch
// waits up to wait) and acts on it. Delivery is at least once: an event is
// acted on, then copied into the merged stream together with the cursor
// in one transaction, so a crash in between repeats the action (the
// actions are idempotent: notification drafts are upserted, unbinding a
// deleted user twice is a no-op) but never the copy.
func (r *Reader) Pass(ctx context.Context, wait time.Duration) error {
	for {
		var since int64
		if err := r.Store.Read(ctx, func(c Repo) error { var err error; since, err = c.Cursor(Stream); return err }); err != nil {
			return err
		}
		evs, err := r.Source.Events(ctx, since, batch, wait)
		wait = 0
		if err != nil {
			return err
		}
		if len(evs) == 0 {
			return nil
		}
		done := 0
		var herr error
		for _, e := range evs {
			if herr = r.handle(ctx, e); herr != nil {
				break
			}
			done++
		}
		if err := r.save(ctx, evs[:done]); err != nil {
			return err
		}
		if herr != nil {
			return herr
		}
		if len(evs) < batch {
			return nil
		}
	}
}

// save copies evs into the merged stream and moves the cursor past them.
func (r *Reader) save(ctx context.Context, evs []api.Event) error {
	if len(evs) == 0 {
		return nil
	}
	err := r.Store.Write(context.WithoutCancel(ctx), func(c Repo) error {
		for _, e := range evs {
			if _, err := c.AppendEvent(port.Event{TS: e.TS, Source: "daemon", SourceSeq: e.Seq, Kind: e.Kind, Subject: e.Subject, Data: e.Data}); err != nil {
				return err
			}
		}
		return c.PutCursor(Stream, evs[len(evs)-1].Seq, r.Clock.Now().Unix())
	})
	if err == nil && r.Follow != nil {
		r.Follow.Notify()
	}
	return err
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

// Run reads continuously, each fetch waiting for the daemon's next event
// (long poll); a failed pass (the daemon is unavailable) is logged and
// retried after retry.
func (r *Reader) Run(ctx context.Context, retry time.Duration) {
	for ctx.Err() == nil {
		if err := r.Pass(ctx, 20*time.Second); err != nil && ctx.Err() == nil {
			r.log().Warn("daemon events", "err", err)
			select {
			case <-ctx.Done():
			case <-time.After(retry):
			}
		}
	}
}
