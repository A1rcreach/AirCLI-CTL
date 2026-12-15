package event

import (
	"context"
	"strings"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// UnitKinds are the event kinds WatchUnits publishes (the wiring passes
// the api constants the control service subscribes with).
type UnitKinds struct{ State, Job, Files Kind }

// rewatch is how often WatchUnits checks the set of units, and retries a
// subscription that failed, without an event in between.
const rewatch = time.Minute

// WatchUnits turns systemd signals for the units returned by units() into
// events of kinds k: state changes, finished jobs and unit file changes.
// It re-subscribes when the set of units changes (checked after every
// event and every minute) and when the subscription ends without being
// cancelled (the bus connection went away): at once, then every minute
// while subscribing fails.
func (b *Bus) WatchUnits(ctx context.Context, u spi.UnitObserver, units func(context.Context) ([]string, error), k UnitKinds) {
	cancel := context.CancelFunc(func() {})
	current := ""
	lost := make(chan struct{}, 1)
	for {
		if list, err := units(ctx); err == nil {
			if key := strings.Join(list, ","); key != current {
				cancel()
				var wctx context.Context
				wctx, cancel = context.WithCancel(ctx)
				if ch, err := u.Watch(wctx, list); err != nil {
					b.log.Error("watch units", "err", err)
					current = ""
				} else {
					current = key
					go b.forward(wctx, ch, k, lost)
				}
			}
		}
		select {
		case <-ctx.Done():
			cancel()
			return
		case <-lost:
			b.log.Warn("unit signals lost (bus connection gone); subscribing again")
			current = ""
		case <-b.Changed():
		case <-time.After(rewatch):
		}
	}
}

// forward publishes the signals of one subscription; when it ends while
// its context is live, the subscription was lost and lost is signalled.
func (b *Bus) forward(ctx context.Context, ch <-chan spi.UnitEvent, k UnitKinds, lost chan<- struct{}) {
	for ev := range ch {
		switch ev.Kind {
		case spi.UnitJob:
			b.Publish(ctx, k.Job, ev.Unit, ev.Result)
		case spi.UnitFilesEvent:
			b.Publish(ctx, k.Files, "", "")
		default:
			b.Publish(ctx, k.State, ev.Unit, ev.ActiveState+"/"+ev.SubState)
		}
	}
	if ctx.Err() == nil {
		select {
		case lost <- struct{}{}:
		default:
		}
	}
}
