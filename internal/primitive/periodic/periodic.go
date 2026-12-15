// Package periodic runs a task at once and then every period until its
// context ends: the control service's daily notification prune and hourly
// certificate scan.
package periodic

import (
	"context"
	"time"
)

// Run calls task now and then every period, until ctx ends (a task
// running then finishes first). It returns when ctx ends.
func Run(ctx context.Context, every time.Duration, task func(context.Context)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		task(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
