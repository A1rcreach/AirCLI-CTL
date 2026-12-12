package event

import (
	"context"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// UnitKinds are the event kinds WatchUnits publishes (the wiring passes
// the api constants the CTL service subscribes with).
type UnitKinds struct{ State, Job, Files Kind }

// WatchUnits turns systemd signals for the units returned by units() into
// events of kinds k: state changes, finished jobs and unit file changes.
// It re-subscribes when the set of units changes (checked after every
// event and every minute).
func (b *Bus) WatchUnits(ctx context.Context, u port.UnitObserver, units func(context.Context) ([]string, error), k UnitKinds) {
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
					go b.forward(ctx, ch, k)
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

func (b *Bus) forward(ctx context.Context, ch <-chan port.UnitEvent, k UnitKinds) {
	for ev := range ch {
		switch ev.Kind {
		case port.UnitJob:
			b.Publish(ctx, k.Job, ev.Unit, ev.Result)
		case port.UnitFilesEvent:
			b.Publish(ctx, k.Files, "", "")
		default:
			b.Publish(ctx, k.State, ev.Unit, ev.ActiveState+"/"+ev.SubState)
		}
	}
}
