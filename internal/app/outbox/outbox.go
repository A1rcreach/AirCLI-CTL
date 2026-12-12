// Package outbox hands the daemon's recorded events (the events table) to
// the CTL service: events.fetch reads after the CTL service's cursor,
// waiting up to a bound for the next event when there is none yet, and
// events.ack drops what the CTL service saved. The
// cursor lives in ctl.db (T-07); the daemon keeps no reader state.
package outbox

import (
	"context"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

var Contract = module.Contract{Module: "outbox", Requires: []module.Name{"event.log"}}

// Log is the recorded event stream (app/event.Bus).
type Log interface {
	Since(ctx context.Context, seq int64, limit int) ([]port.Event, error)
	Changed() <-chan struct{}
	Prune(ctx context.Context, through int64) error
}

// MaxWait bounds how long one fetch waits for a first event.
const MaxWait = 25 * time.Second

type Module struct {
	Log Log
}

func (m *Module) Ops() []module.OpDef {
	return []module.OpDef{
		{Op: api.OpEventsFetch, Class: access.LinkOnly, Effect: module.Read, Resource: module.SystemResource, Handler: m.fetch},
		{Op: api.OpEventsAck, Class: access.LinkOnly, Effect: module.Local, Confirm: module.ConfirmUpstream, Resource: module.SystemResource, Handler: m.ack},
	}
}

func (m *Module) fetch(c *module.Call) (any, error) {
	p := c.Params.(*api.EventsFetchParams)
	limit := p.Limit
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	wait := min(time.Duration(p.WaitMs)*time.Millisecond, MaxWait)
	deadline := time.After(wait)
	for {
		changed := m.Log.Changed()
		es, err := m.Log.Since(c.Ctx, p.Since, limit)
		if err != nil || len(es) > 0 || wait <= 0 {
			return toAPI(es), err
		}
		select {
		case <-changed:
		case <-deadline:
			return []api.Event{}, nil
		case <-c.Ctx.Done():
			return []api.Event{}, nil
		}
	}
}

func toAPI(es []port.Event) []api.Event {
	out := make([]api.Event, 0, len(es))
	for _, e := range es {
		out = append(out, api.Event{Seq: e.Seq, TS: e.TS, Kind: e.Kind, Subject: e.Subject, Data: e.Data})
	}
	return out
}

// ack drops the events the CTL service saved: the daemon keeps only what
// the CTL service has not read yet.
func (m *Module) ack(c *module.Call) (any, error) {
	p := c.Params.(*api.EventsAckParams)
	return struct{}{}, m.Log.Prune(c.Ctx, p.Through)
}
