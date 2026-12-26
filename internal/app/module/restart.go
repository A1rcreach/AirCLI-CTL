package module

import (
	"context"
	"encoding/json"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// SelfRestart restarts a unit that carries the caller's own reply: the
// control service (every web request, and its gateway child with it).
// The calling handler commits its journal operation first (that commit
// is the receipt), with the promise of the restart opened before it
// (Promise), and returns Receipt{Result, Then: Keep(promise, op,
// r.After(opID))}; the dispatcher sends the reply and only then runs the
// restart. The outcome is the events Restarted or
// RestartFailed; a failure also notifies the administrators. A
// crash between the receipt and the restart is reported at recovery
// (Interrupted) like a failure.
type SelfRestart struct {
	Env   Env
	Units spi.UnitControl
	Unit  string
	// Restarted and RestartFailed are the event kinds of the outcome (the
	// module's contract must emit them).
	Restarted, RestartFailed string
	// Title heads the failure notification.
	// Retry is the command that restarts the unit by hand.
	Retry string
	// Unfinished is the body key of the notification when a crash stopped
	// the restart after the receipt and something waits for it ("": the
	// unit just runs as it was, notify.<RestartFailed>.body_interrupted).
	Unfinished string
}

// After is the restart to run once the reply is out.
func (r SelfRestart) After(opID string) func(ctx context.Context) error {
	env := r.Env
	return func(ctx context.Context) error {
		res, err := r.Units.Restart(ctx, r.Unit)
		if err == nil && res == "done" {
			env.Events.Publish(ctx, event.Kind(r.Restarted), r.Unit, opID)
			return nil
		}
		reason := string(res)
		if err != nil {
			reason = err.Error()
		}
		env.Events.Publish(ctx, event.Kind(r.RestartFailed), r.Unit, opID)
		env.Notify(ctx, api.NotifyDraft{Topic: r.RestartFailed, Severity: api.NotifyError, Subject: r.Unit, Title: api.T(api.NotifyTitle(r.RestartFailed), "unit", r.Unit),
			Audience: api.NotifyAudience{Kind: api.NotifyAdmins}, Body: api.T(api.NotifyBody(r.RestartFailed), "unit", r.Unit, "op", opID, "reason", reason)})
		return nil
	}
}

// Outcomes are the events reporting the restart (Promised).
func (r SelfRestart) Outcomes(json.RawMessage) []string {
	return []string{r.Restarted, r.RestartFailed}
}

// Interrupted reports a restart a crash stopped after its receipt: it
// never ran, the unit runs as before; the notification says what waits
// for it and how to restart by hand (Promised).
func (r SelfRestart) Interrupted(ctx context.Context, _ json.RawMessage, opID string) error {
	key := api.NotifyBody(r.RestartFailed) + "_interrupted"
	if r.Unfinished != "" {
		key = r.Unfinished
	}
	r.Env.Events.Publish(ctx, event.Kind(r.RestartFailed), r.Unit, opID)
	r.Env.Notify(ctx, api.NotifyDraft{Topic: r.RestartFailed, Severity: api.NotifyError, Subject: r.Unit, Title: api.T(api.NotifyTitle(r.RestartFailed), "unit", r.Unit),
		Audience: api.NotifyAudience{Kind: api.NotifyAdmins}, Body: api.T(key, "unit", r.Unit, "op", opID, "retry", r.Retry)})
	return nil
}
