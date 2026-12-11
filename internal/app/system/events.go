package system

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/ports"
)

// Events stores events and wakes followers (implements kit.Publisher).
type Events struct {
	Store ports.Store
	Now   func() time.Time
	Log   *slog.Logger
	// OnPublish, when set, is told the kind of every published event.
	OnPublish func(kind string)

	mu   sync.Mutex
	wake chan struct{}
}

var _ kit.Publisher = (*Events)(nil)

func (e *Events) waiter() <-chan struct{} {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.wake == nil {
		e.wake = make(chan struct{})
	}
	return e.wake
}

// Publish appends an event and wakes followers.
func (e *Events) Publish(ctx context.Context, kind, subject, data string) {
	err := e.Store.Write(context.WithoutCancel(ctx), func(tx ports.Tx) error {
		_, err := tx.AppendEvent(ports.Event{TS: e.Now().Unix(), Kind: kind, Subject: subject, Data: data})
		return err
	})
	if err != nil && e.Log != nil {
		e.Log.Error("event", "err", err)
	}
	e.mu.Lock()
	if e.wake != nil {
		close(e.wake)
		e.wake = nil
	}
	e.mu.Unlock()
	if e.OnPublish != nil {
		e.OnPublish(kind)
	}
}

func toAPI(es []ports.Event) []api.Event {
	out := make([]api.Event, 0, len(es))
	for _, e := range es {
		out = append(out, api.Event{Seq: e.Seq, TS: e.TS, Kind: e.Kind, Subject: e.Subject, Data: e.Data})
	}
	return out
}

func (e *Events) since(ctx context.Context, seq int64, limit int) ([]ports.Event, error) {
	var es []ports.Event
	err := e.Store.Read(ctx, func(tx ports.Tx) error {
		var err error
		es, err = tx.ListEvents(seq, limit)
		return err
	})
	return es, err
}

// handle implements events.list (streams when follow=true).
func (e *Events) handle(c *kit.Call) (any, error) {
	p := c.Params.(*api.EventsParams)
	limit := p.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	if !p.Follow {
		es, err := e.since(c.Ctx, p.Since, limit)
		return toAPI(es), err
	}
	seq := p.Since
	for {
		w := e.waiter()
		es, err := e.since(c.Ctx, seq, 1000)
		if err != nil {
			return nil, err
		}
		if len(es) > 0 {
			if err := c.Emit(toAPI(es)); err != nil {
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
			// keep-alive so dead clients are noticed
			if err := c.Emit([]api.Event{}); err != nil {
				return nil, err
			}
		}
	}
}

// WatchUnits subscribes to the units returned by units() and records
// state changes as unit.state, finished jobs as unit.job and unit file
// changes as unit.files events; it re-subscribes when the set of units
// changes (checked whenever an event is published, and every minute).
func (e *Events) WatchUnits(ctx context.Context, u ports.Units, units func(context.Context) ([]string, error)) {
	var cancel context.CancelFunc = func() {}
	current := ""
	for {
		list, err := units(ctx)
		if err == nil {
			key := ""
			for _, n := range list {
				key += n + ","
			}
			if key != current {
				cancel()
				var wctx context.Context
				wctx, cancel = context.WithCancel(ctx)
				ch, werr := u.Watch(wctx, list)
				if werr != nil {
					if e.Log != nil {
						e.Log.Error("watch units", "err", werr)
					}
				} else {
					current = key
					go func() {
						for ev := range ch {
							switch ev.Kind {
							case ports.UnitJob:
								e.Publish(ctx, "unit.job", ev.Unit, ev.Result)
							case ports.UnitFilesEvent:
								e.Publish(ctx, "unit.files", "", "")
							default:
								e.Publish(ctx, "unit.state", ev.Unit, ev.ActiveState+"/"+ev.SubState)
							}
						}
					}()
				}
			}
		}
		select {
		case <-ctx.Done():
			cancel()
			return
		case <-e.waiter():
		case <-time.After(time.Minute):
		}
	}
}
