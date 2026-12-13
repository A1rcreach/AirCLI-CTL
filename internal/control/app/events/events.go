// Package events is the CTL service's merged event stream (the event_stream
// table of ctl.db): the daemon's machine events copied in by the reader
// (control/app/feed, source "daemon"), and the business events the CTL
// service's own modules publish after a change committed (source "ctl").
// system.events and airctl events --follow read it.
package events

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

// Sources of the merged stream.
const (
	SourceDaemon = "daemon"
	SourceCTL    = "ctl"
)

// Log is the merged stream.
type Log struct {
	Store port.UnitOfWork[port.EventRepo]
	Clock clock.Clock
	Log   *slog.Logger

	mu   sync.Mutex
	wake chan struct{}
	subs []subscription
}

// subscription is an in-process reaction to the CTL service's own
// business events (Subscribe).
type subscription struct {
	kinds map[string]bool
	fn    func()
}

// Subscribe calls fn after every business event of one of kinds was
// appended (in the publishing goroutine: fn must not block). Composition
// roots wire it, so a reacting module never depends on the publishing
// one. A crash between the append and fn loses the call: a reacting
// module keeps its own fallback (reconcile: its periodic pass).
func (l *Log) Subscribe(kinds []string, fn func()) {
	set := map[string]bool{}
	for _, k := range kinds {
		set[k] = true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.subs = append(l.subs, subscription{kinds: set, fn: fn})
}

func (l *Log) Name() string { return "system.events" }

func (l *Log) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpSystemEvents, Class: policy.PublicRead, Effect: module.Read, Resource: module.NoResource, Handler: l.events},
	}
}

// Changed returns a channel closed at the next append.
func (l *Log) Changed() <-chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.wake == nil {
		l.wake = make(chan struct{})
	}
	return l.wake
}

// Notify wakes the followers after events were appended.
func (l *Log) Notify() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.wake != nil {
		close(l.wake)
		l.wake = nil
	}
}

// Publish appends a business event in its own transaction; call it
// only after the change committed (a plan request, a background pass). A
// failed append is logged: the change itself stands. A local request
// appends in its one write transaction instead (Append, then Published).
func (l *Log) Publish(ctx context.Context, kind, subject, data string) {
	err := l.Store.Write(context.WithoutCancel(ctx), func(r port.EventRepo) error { return l.Append(r, kind, subject, data) })
	if err != nil {
		l.log().Error("business event not recorded", "kind", kind, "err", err)
		return
	}
	l.Published(kind)
}

// Append appends a business event inside the caller's write transaction:
// the change and its event commit together.
func (l *Log) Append(r port.EventRepo, kind, subject, data string) error {
	_, err := r.AppendEvent(port.Event{TS: l.Clock.Now().Unix(), Source: SourceCTL, Kind: kind, Subject: subject, Data: data})
	return err
}

// Published wakes the followers and calls the subscribers of kind after
// an appended event committed.
func (l *Log) Published(kind string) {
	l.Notify()
	l.mu.Lock()
	subs := l.subs
	l.mu.Unlock()
	for _, s := range subs {
		if s.kinds[kind] {
			s.fn()
		}
	}
}

func (l *Log) log() *slog.Logger {
	if l.Log == nil {
		return slog.Default()
	}
	return l.Log
}

func (l *Log) since(ctx context.Context, seq int64, limit int) ([]api.Event, error) {
	return l.list(ctx, func(r port.EventRepo) ([]port.Event, error) { return r.ListEvents(seq, limit) })
}

func (l *Log) list(ctx context.Context, read func(port.EventRepo) ([]port.Event, error)) ([]api.Event, error) {
	var es []port.Event
	err := l.Store.Read(ctx, func(r port.EventRepo) (err error) { es, err = read(r); return })
	out := make([]api.Event, 0, len(es))
	for _, e := range es {
		out = append(out, api.Event{Seq: e.Seq, TS: e.TS, Source: e.Source, Kind: e.Kind, Subject: e.Subject, Data: e.Data})
	}
	return out, err
}

// events implements system.events (streams when follow=true).
func (l *Log) events(c *module.Call) (any, error) {
	p := c.Params.(*api.EventsParams)
	if !p.Follow {
		limit := p.Limit
		if limit <= 0 || limit > 1000 {
			limit = 100
		}
		return l.list(c.Ctx, func(r port.EventRepo) ([]port.Event, error) { return r.LatestEvents(p.Since, p.Before, limit) })
	}
	// like journalctl -f: the newest Limit events first (none for 0),
	// then every later one
	limit := min(max(p.Limit, 0), 1000)
	last, err := l.list(c.Ctx, func(r port.EventRepo) ([]port.Event, error) { return r.LatestEvents(p.Since, 0, max(limit, 1)) })
	if err != nil {
		return nil, err
	}
	seq := p.Since
	if len(last) > 0 {
		seq = last[len(last)-1].Seq
	}
	// the first message is sent at once, empty when there is no backlog:
	// the follower knows the stream stands
	if err := c.Emit(last[max(len(last)-limit, 0):]); err != nil {
		return nil, err
	}
	for {
		w := l.Changed()
		es, err := l.since(c.Ctx, seq, 1000)
		if err != nil {
			return nil, err
		}
		if len(es) > 0 {
			if err := c.Emit(es); err != nil {
				return nil, err
			}
			seq = es[len(es)-1].Seq
			continue
		}
		select {
		case <-c.Ctx.Done():
			return []api.Event{}, nil
		case <-w:
		case <-time.After(30 * time.Second):
			if err := c.Emit([]api.Event{}); err != nil {
				return nil, err
			}
		}
	}
}
