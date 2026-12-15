// Package feed reads the host agent's outbox into the control plane: every
// event is copied into the merged stream (event_stream), and the events a
// handler is registered for are acted on (a notification draft becomes an
// inbox notification, a scan report becomes monitor findings, a deleted
// host user unbinds its accounts). How far it
// has read is kept in ctl.db (event_cursor); events it has saved are acked
// to the host agent (events.ack), which then drops them.
//
// Delivery to handlers is at least once: an event is acted on first, then
// copied together with the cursor in one transaction, so a crash in
// between repeats the action but never the copy. Every handler must
// therefore be idempotent under the event's key (see Handler); the world
// test TestFeedHandlersIdempotent replays each registered kind.
package feed

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

// Stream is the cursor name of the host agent's event log.
const Stream = "daemon.events"

// Event kinds the reader acts on; every other event is only copied.
const (
	KindDraft = api.EventNotifyDraft
	KindScan  = api.EventMonitorScanned
)

// batch is how many events one pass reads at most.
const batch = 500

// Source reads the host agent's outbox after a sequence (events.fetch),
// waiting up to wait for a first event, and acks what was saved.
type Source interface {
	Events(ctx context.Context, since int64, limit int, wait time.Duration) ([]api.Event, error)
	Ack(ctx context.Context, through int64) error
}

// Repo is what the reader writes in one transaction: the copied events
// and the cursor past them.
type Repo interface {
	port.CursorRepo
	port.EventRepo
}

// Follow wakes the followers of the merged stream (control/app/events).
type Follow interface{ Notify() }

// Handler acts on the events of one kind. Apply may run more than once for
// the same event (at-least-once delivery): it must be idempotent under key
// ("daemon.events:<seq>"), either by using the key to skip what it already
// did or because its effect is the same when repeated. A failed Apply is
// retried at the next pass; an event it cannot ever handle should be
// logged and skipped (nil).
type Handler struct {
	Kind  string
	Apply func(ctx context.Context, e api.Event, key string) error
}

// Notifier stores a notification draft once per event key
// (control/app/notify).
type Notifier interface {
	Notify(ctx context.Context, d dn.Draft, eventKey string) error
}

// Reconciler asks for a reconcile pass (control/app/reconcile); a pass
// announces only changed drift, so a repeated trigger changes nothing.
type Reconciler interface {
	Kinds() []string
	Trigger()
}

// Scans records the host agent's scan reports (control/app/monitor).
type Scans interface {
	Ingest(ctx context.Context, e api.Event, key string) error
}

// Handlers are the control plane's handlers of daemon events.
func Handlers(n Notifier, r Reconciler, s Scans, log *slog.Logger) []Handler {
	hs := []Handler{
		{Kind: KindDraft, Apply: func(ctx context.Context, e api.Event, key string) error {
			var d api.NotifyDraft
			if err := json.Unmarshal([]byte(e.Data), &d); err != nil {
				// a malformed draft is skipped, not retried forever
				log.Error("notification draft unreadable", "seq", e.Seq, "err", err)
				return nil
			}
			return n.Notify(ctx, draft(d), key)
		}},
		{Kind: KindScan, Apply: s.Ingest},
	}
	for _, k := range r.Kinds() {
		hs = append(hs, Handler{Kind: k, Apply: func(context.Context, api.Event, string) error { r.Trigger(); return nil }})
	}
	return hs
}

// Reader is the event reader.
type Reader struct {
	Source   Source
	Store    port.UnitOfWork[Repo]
	Follow   Follow
	Handlers []Handler
	Clock    clock.Clock
	Log      *slog.Logger
}

// Key is the idempotency key of a daemon event.
func Key(seq int64) string { return fmt.Sprintf("%s:%d", Stream, seq) }

// Kinds lists the kinds handlers are registered for, each once.
func (r *Reader) Kinds() []string {
	out := make([]string, 0, len(r.Handlers))
	for _, h := range r.Handlers {
		if !slices.Contains(out, h.Kind) {
			out = append(out, h.Kind)
		}
	}
	return out
}

// Handle runs every handler of e's kind in order, stopping at the first
// error (none: nothing to do).
func (r *Reader) Handle(ctx context.Context, e api.Event) error {
	for _, h := range r.Handlers {
		if h.Kind == e.Kind {
			if err := h.Apply(ctx, e, Key(e.Seq)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Pass reads every event after the cursor (in batches; the first fetch
// waits up to wait), acts on it, saves it and acks it.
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
			if herr = r.Handle(ctx, e); herr != nil {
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

// save copies evs into the merged stream, moves the cursor past them and
// acks them; a failed ack is retried with the next save.
func (r *Reader) save(ctx context.Context, evs []api.Event) error {
	if len(evs) == 0 {
		return nil
	}
	last := evs[len(evs)-1].Seq
	err := r.Store.Write(context.WithoutCancel(ctx), func(c Repo) error {
		for _, e := range evs {
			if _, err := c.AppendEvent(port.Event{TS: e.TS, Source: port.SourceAgent, SourceSeq: e.Seq, Kind: e.Kind, Subject: e.Subject, Data: e.Data}); err != nil {
				return err
			}
		}
		return c.PutCursor(Stream, last, r.Clock.Now().Unix())
	})
	if err != nil {
		return err
	}
	if r.Follow != nil {
		r.Follow.Notify()
	}
	if err := r.Source.Ack(ctx, last); err != nil {
		r.log().Warn("daemon events not acked", "through", last, "err", err)
	}
	return nil
}

func (r *Reader) log() *slog.Logger {
	if r.Log == nil {
		return slog.Default()
	}
	return r.Log
}

// Backoff is the retry delay after failed passes: Min doubled per failure
// up to Max, back to Min after a success.
type Backoff struct {
	Min, Max time.Duration
	fails    int
}

// Fail records a failure and returns the delay before the next try and
// whether to log it: the 1st, 2nd, 4th, 8th… failure in a row is logged,
// so a long outage logs about once per doubling, not once per try.
func (b *Backoff) Fail() (time.Duration, bool) {
	b.fails++
	d := b.Min
	for i := 1; i < b.fails && d < b.Max; i++ {
		d *= 2
	}
	return min(d, b.Max), b.fails&(b.fails-1) == 0
}

// Succeed resets the delay; it reports how many failures preceded.
func (b *Backoff) Succeed() int {
	n := b.fails
	b.fails = 0
	return n
}

// Run reads continuously, each fetch waiting for the host agent's next event
// (long poll); failed passes (the host agent is unavailable) are retried with
// exponential backoff from 1 s to 30 s, reset by the first success.
func (r *Reader) Run(ctx context.Context) {
	b := Backoff{Min: time.Second, Max: 30 * time.Second}
	for ctx.Err() == nil {
		err := r.Pass(ctx, 20*time.Second)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			if n := b.Succeed(); n > 0 {
				r.log().Info("daemon events reachable again", "failures", n)
			}
			continue
		}
		d, loud := b.Fail()
		if loud {
			r.log().Warn("daemon events", "err", err, "retry_in", d)
		}
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
}

// draft is the inbox's form of a daemon draft (validated by the inbox).
func draft(d api.NotifyDraft) dn.Draft {
	return dn.Draft{Topic: d.Topic, Severity: dn.Severity(d.Severity), Subject: d.Subject, Title: dn.Text(d.Title), Body: dn.Text(d.Body),
		Audience: dn.Audience{Kind: dn.AudienceKind(d.Audience.Kind), Value: d.Audience.Name}, DedupeKey: d.DedupeKey}
}
