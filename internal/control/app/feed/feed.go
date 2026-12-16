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
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	dn "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

// Stream is the cursor name of the host agent's event log.
const Stream = "daemon.events"

// Event kinds the reader acts on; every other event is only copied.
const (
	KindDraft     = api.EventNotifyDraft
	KindScan      = api.EventMonitorScanned
	KindScanChunk = api.EventMonitorScannedChunk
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
	Kind        string
	PayloadType reflect.Type // nil when the handler intentionally ignores event data
	Apply       func(ctx context.Context, e api.Event, key string, payload any) error
}

// EventDefinition is the consumed event contract. A nil PayloadType explicitly
// means the handler treats the event as a signal and ignores Data.
type EventDefinition struct {
	Kind        string
	PayloadType reflect.Type
}

// TypedHandler binds an event kind to a concrete payload type at compile time.
func TypedHandler[P any](kind string, apply func(context.Context, api.Event, string, *P) error) Handler {
	return Handler{Kind: kind, PayloadType: reflect.TypeFor[P](), Apply: func(ctx context.Context, e api.Event, key string, payload any) error {
		p, ok := payload.(*P)
		if !ok {
			return fmt.Errorf("event %s payload has type %T, want *%s", kind, payload, reflect.TypeFor[P]())
		}
		return apply(ctx, e, key, p)
	}}
}

// Notifier stores a notification draft once per event key
// (control/app/notify).
type Notifier = module.Notifier

// Reconciler asks for a reconcile pass (control/app/reconcile); a pass
// announces only changed drift, so a repeated trigger changes nothing.
type Reconciler interface {
	Kinds() []string
	Trigger()
}

// Scans records the host agent's scan reports (control/app/monitor).
type Scans interface {
	IngestSummary(ctx context.Context, report api.FsScanned, key string) error
	IngestChunk(ctx context.Context, chunk api.FsScanChunk, key string) error
}

// Handlers are the control plane's handlers of daemon events.
func Handlers(n Notifier, r Reconciler, s Scans) []Handler {
	hs := []Handler{
		TypedHandler(KindDraft, func(ctx context.Context, _ api.Event, key string, d *api.NotifyDraft) error {
			return n.Notify(ctx, draft(*d), key)
		}),
		TypedHandler(KindScan, func(ctx context.Context, _ api.Event, key string, report *api.FsScanned) error {
			return s.IngestSummary(ctx, *report, key)
		}),
		TypedHandler(KindScanChunk, func(ctx context.Context, _ api.Event, key string, chunk *api.FsScanChunk) error {
			return s.IngestChunk(ctx, *chunk, key)
		}),
	}
	for _, k := range r.Kinds() {
		hs = append(hs, Handler{Kind: k, Apply: func(context.Context, api.Event, string, any) error { r.Trigger(); return nil }})
	}
	return hs
}

// ConsumedEvents declares every event the feed processes. Structured events
// use their wire payload types and reconcile triggers intentionally ignore data.
func ConsumedEvents(triggerKinds []string) []EventDefinition {
	defs := []EventDefinition{
		{Kind: KindDraft, PayloadType: reflect.TypeFor[api.NotifyDraft]()},
		{Kind: KindScan, PayloadType: reflect.TypeFor[api.FsScanned]()},
		{Kind: KindScanChunk, PayloadType: reflect.TypeFor[api.FsScanChunk]()},
	}
	for _, kind := range triggerKinds {
		defs = append(defs, EventDefinition{Kind: kind})
	}
	return defs
}

// ValidateHandlers ensures each declared event has exactly one handler and
// that its payload type matches the registered event contract.
func ValidateHandlers(handlers []Handler, definitions []EventDefinition) error {
	defined := map[string]EventDefinition{}
	var problems []string
	for _, def := range definitions {
		if def.Kind == "" {
			problems = append(problems, "event definition has no kind")
			continue
		}
		if _, exists := defined[def.Kind]; exists {
			problems = append(problems, "duplicate event definition: "+def.Kind)
			continue
		}
		defined[def.Kind] = def
	}
	seen := map[string]bool{}
	for _, h := range handlers {
		if h.Kind == "" {
			problems = append(problems, "event handler has no kind")
			continue
		}
		if seen[h.Kind] {
			problems = append(problems, "duplicate event handler: "+h.Kind)
		}
		seen[h.Kind] = true
		if h.Apply == nil {
			problems = append(problems, "event handler has no processor: "+h.Kind)
		}
		def, ok := defined[h.Kind]
		if !ok {
			problems = append(problems, "event handler has no consumed-kind declaration: "+h.Kind)
		} else if h.PayloadType != def.PayloadType {
			problems = append(problems, fmt.Sprintf("event %s payload type is %v, want %v", h.Kind, h.PayloadType, def.PayloadType))
		}
	}
	for kind := range defined {
		if !seen[kind] {
			problems = append(problems, "no event handler: "+kind)
		}
	}
	if len(problems) == 0 {
		return nil
	}
	slices.Sort(problems)
	return fmt.Errorf("control-plane event handlers: %s", strings.Join(problems, "; "))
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
			var payload any
			if h.PayloadType != nil {
				payload = reflect.New(h.PayloadType).Interface()
				if err := json.Unmarshal([]byte(e.Data), payload); err != nil {
					r.log().Error("daemon event payload unreadable", "kind", e.Kind, "seq", e.Seq, "err", err)
					return nil
				}
			}
			if err := h.Apply(ctx, e, Key(e.Seq), payload); err != nil {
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
