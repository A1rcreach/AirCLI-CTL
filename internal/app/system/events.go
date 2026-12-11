package system

import (
	"context"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// EventLog is the recorded event stream system.events reads (app/event.Bus).
type EventLog interface {
	Since(ctx context.Context, seq int64, limit int) ([]port.Event, error)
	Changed() <-chan struct{}
}

func toAPI(es []port.Event) []api.Event {
	out := make([]api.Event, 0, len(es))
	for _, e := range es {
		out = append(out, api.Event{Seq: e.Seq, TS: e.TS, Kind: e.Kind, Subject: e.Subject, Data: e.Data})
	}
	return out
}

// handle implements system.events (streams when follow=true).
func (m *Module) events(c *module.Call) (any, error) {
	p := c.Params.(*api.EventsParams)
	limit := p.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	if !p.Follow {
		es, err := m.Log.Since(c.Ctx, p.Since, limit)
		return toAPI(es), err
	}
	seq := p.Since
	for {
		w := m.Log.Changed()
		es, err := m.Log.Since(c.Ctx, seq, 1000)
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
