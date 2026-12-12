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
)

// Sources of the merged stream.
const (
	SourceDaemon = "daemon"
	SourceCTL    = "ctl"
)

// Log is the merged stream.
type Log struct {
	Store port.UnitOfWork[port.EventRepo]
	Clock port.Clock
	Log   *slog.Logger

	mu   sync.Mutex
	wake chan struct{}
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

// Publish appends a business event; call it only after the change
// committed. A failed append is logged: the change itself stands.
func (l *Log) Publish(ctx context.Context, kind, subject, data string) {
	err := l.Store.Write(context.WithoutCancel(ctx), func(r port.EventRepo) error {
		_, err := r.AppendEvent(port.Event{TS: l.Clock.Now().Unix(), Source: SourceCTL, Kind: kind, Subject: subject, Data: data})
		return err
	})
	if err != nil {
		l.log().Error("business event not recorded", "kind", kind, "err", err)
		return
	}
	l.Notify()
}

func (l *Log) log() *slog.Logger {
	if l.Log == nil {
		return slog.Default()
	}
	return l.Log
}

func (l *Log) since(ctx context.Context, seq int64, limit int) ([]api.Event, error) {
	var es []port.Event
	err := l.Store.Read(ctx, func(r port.EventRepo) (err error) { es, err = r.ListEvents(seq, limit); return })
	out := make([]api.Event, 0, len(es))
	for _, e := range es {
		out = append(out, api.Event{Seq: e.Seq, TS: e.TS, Source: e.Source, Kind: e.Kind, Subject: e.Subject, Data: e.Data})
	}
	return out, err
}

// events implements system.events (streams when follow=true).
func (l *Log) events(c *module.Call) (any, error) {
	p := c.Params.(*api.EventsParams)
	limit := p.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	if !p.Follow {
		return l.since(c.Ctx, p.Since, limit)
	}
	seq := p.Since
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
