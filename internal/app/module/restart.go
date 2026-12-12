package module

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// SelfRestart restarts a unit that carries the caller's own reply: the
// CTL service (every web request) and the gateway (the console route).
// The calling handler commits its journal operation first (that commit
// is the receipt) and returns Receipt{Result, Then: r.After(env, opID)};
// the dispatcher sends the reply and only then runs the restart. The
// outcome is the event <Event>.restarted or <Event>.restart_failed; a
// failure also notifies the administrators.
type SelfRestart struct {
	Units port.UnitControl
	Unit  string
	// Event is the event kind prefix ("ctl", "gateway"); the module's
	// contract must emit it.
	Event string
	// Title heads the failure notification.
	Title string
}

// After is the restart to run once the reply is out.
func (r SelfRestart) After(env Env, opID string) func(ctx context.Context) {
	return func(ctx context.Context) {
		res, err := r.Units.Restart(ctx, r.Unit)
		if err == nil && res == "done" {
			env.Events.Publish(ctx, event.Kind(r.Event+".restarted"), r.Unit, opID)
			return
		}
		reason := string(res)
		if err != nil {
			reason = err.Error()
		}
		env.Events.Publish(ctx, event.Kind(r.Event+".restart_failed"), r.Unit, opID)
		env.Notify(ctx, notify.Draft{Topic: r.Event + ".restart_failed", Severity: notify.Error, Subject: r.Unit, Title: r.Title,
			Audience: notify.Audience{Kind: notify.Admins}, Body: "restart of " + r.Unit + " (operation " + opID + ") failed: " + reason})
	}
}
