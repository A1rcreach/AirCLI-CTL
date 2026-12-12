package system

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/notify"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// CTLService is the CTL service's unit as the system module drives it
// ("" Unit: no CTL service is configured).
type CTLService struct {
	Unit  string
	Units port.UnitControl
}

// ctlRestart restarts the CTL service with the receipt first: the
// journal operation commits (that is the receipt the caller gets), the
// reply goes out, and only then is the unit restarted. A web request
// arrives through the CTL service itself, so restarting before replying
// would cut the reply. The outcome is the event ctl.restarted or
// ctl.restart_failed (the latter also notifies the administrators).
func (m *Module) ctlRestart(c *module.Call) (any, error) {
	unit := m.CTL.Unit
	if unit == "" {
		return nil, fault.New(fault.Unsupported, "no CTL service is configured (web.ctl_unit)")
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSystemCTLRestart), unit, c.Subject.UID, map[string]string{"unit": unit}, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	if err := op.Prepared(c.Ctx); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	if err := op.Commit(c.Ctx); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	receipt := api.CTLRestartResult{OpID: op.ID(), Unit: unit, Message: "receipt recorded; " + unit + " restarts after this reply"}
	return module.Receipt{Result: receipt, Then: func(ctx context.Context) { m.restartCTL(ctx, op.ID(), unit) }}, nil
}

func (m *Module) restartCTL(ctx context.Context, opID, unit string) {
	res, err := m.CTL.Units.Restart(ctx, unit)
	if err == nil && res == "done" {
		m.Env.Events.Publish(ctx, "ctl.restarted", unit, opID)
		return
	}
	reason := string(res)
	if err != nil {
		reason = err.Error()
	}
	m.Env.Events.Publish(ctx, "ctl.restart_failed", unit, opID)
	m.Env.Notify(ctx, notify.Draft{Topic: "ctl.restart_failed", Severity: notify.Error, Subject: unit, Title: "CTL service restart failed",
		Audience: notify.Audience{Kind: notify.Admins}, Body: "restart of " + unit + " (operation " + opID + ") failed: " + reason})
}
