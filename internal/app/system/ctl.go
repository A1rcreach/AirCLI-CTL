package system

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// CTLService is the CTL service's unit as the system module drives it
// ("" Unit: no CTL service is configured).
type CTLService struct {
	Unit  string
	Units port.UnitControl
}

// ctlRestart restarts the CTL service with the receipt first (see
// module.SelfRestart): a web request arrives through the CTL service
// itself, so restarting before replying would cut the reply.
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
	restart := module.SelfRestart{Units: m.CTL.Units, Unit: unit, Event: "ctl", Title: "CTL service restart failed"}
	return module.Receipt{Result: api.RestartReceipt{OpID: op.ID(), Unit: unit, Message: "receipt recorded; " + unit + " restarts after this reply"},
		Then: restart.After(m.Env, op.ID())}, nil
}
