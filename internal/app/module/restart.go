package module

import (
	"context"
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// SelfRestart restarts a unit that carries the caller's own reply: the
// CTL service (every web request) and the gateway (the console route).
// The calling handler commits its journal operation first (that commit
// is the receipt), with the promise of the restart opened before it
// (Promise), and returns Receipt{Result, Then: Keep(promise, op,
// r.After(opID))}; the dispatcher sends the reply and only then runs the
// restart. The outcome is the event <Event>.restarted or
// <Event>.restart_failed; a failure also notifies the administrators. A
// crash between the receipt and the restart is reported at recovery
// (Interrupted) like a failure.
type SelfRestart struct {
	Env   Env
	Units spi.UnitControl
	Unit  string
	// Event is the event kind prefix ("ctl", "gateway"); the module's
	// contract must emit it.
	Event string
	// Title heads the failure notification.
	Title string
	// Retry is the command that restarts the unit by hand.
	Retry string
	// Unfinished says what waits for the restart, when a crash stopped it
	// after the receipt ("": nothing, the unit just runs as it was).
	Unfinished string
}

// After is the restart to run once the reply is out.
func (r SelfRestart) After(opID string) func(ctx context.Context) {
	env := r.Env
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
		env.Notify(ctx, api.NotifyDraft{Topic: r.Event + ".restart_failed", Severity: api.NotifyError, Subject: r.Unit, Title: r.Title,
			Audience: api.NotifyAudience{Kind: api.NotifyAdmins}, Body: "restart of " + r.Unit + " (operation " + opID + ") failed: " + reason})
	}
}

// Outcomes are the events reporting the restart (Promised).
func (r SelfRestart) Outcomes(json.RawMessage) []string {
	return []string{r.Event + ".restarted", r.Event + ".restart_failed"}
}

// Interrupted reports a restart a crash stopped after its receipt: it
// never ran, the unit runs as before; the notification says what waits
// for it and how to restart by hand (Promised).
func (r SelfRestart) Interrupted(ctx context.Context, _ json.RawMessage, opID string) {
	state := "nothing was changed, " + r.Unit + " keeps running as it was"
	if r.Unfinished != "" {
		state = r.Unfinished
	}
	r.Env.Events.Publish(ctx, event.Kind(r.Event+".restart_failed"), r.Unit, opID)
	r.Env.Notify(ctx, api.NotifyDraft{Topic: r.Event + ".restart_failed", Severity: api.NotifyError, Subject: r.Unit, Title: r.Title,
		Audience: api.NotifyAudience{Kind: api.NotifyAdmins}, Body: "restart of " + r.Unit + " (operation " + opID + "): the daemon stopped before carrying it out; " + state + " (restart it with " + r.Retry + ")"})
}
