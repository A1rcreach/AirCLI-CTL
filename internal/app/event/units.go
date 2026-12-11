package event

import (
	"context"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Unit signal kinds.
const (
	UnitState Kind = "unit.state"
	UnitJob   Kind = "unit.job"
	UnitFiles Kind = "unit.files"
)

// WatchUnits turns systemd signals for the units returned by units() into
// events: state changes (unit.state), finished jobs (unit.job) and unit
// file changes (unit.files). It re-subscribes when the set of units
// changes (checked after every event and every minute).
func (b *Bus) WatchUnits(ctx context.Context, u port.UnitObserver, units func(context.Context) ([]string, error)) {
	cancel := context.CancelFunc(func() {})
	current := ""
	for {
		if list, err := units(ctx); err == nil {
			if key := strings.Join(list, ","); key != current {
				cancel()
				var wctx context.Context
				wctx, cancel = context.WithCancel(ctx)
				if ch, err := u.Watch(wctx, list); err != nil {
					b.log.Error("watch units", "err", err)
				} else {
					current = key
					go b.forward(ctx, ch)
				}
			}
		}
		select {
		case <-ctx.Done():
			cancel()
			return
		case <-b.Changed():
		case <-time.After(time.Minute):
		}
	}
}

func (b *Bus) forward(ctx context.Context, ch <-chan port.UnitEvent) {
	for ev := range ch {
		switch ev.Kind {
		case port.UnitJob:
			b.Publish(ctx, UnitJob, ev.Unit, ev.Result)
		case port.UnitFilesEvent:
			b.Publish(ctx, UnitFiles, "", "")
		default:
			b.Publish(ctx, UnitState, ev.Unit, ev.ActiveState+"/"+ev.SubState)
		}
	}
}
