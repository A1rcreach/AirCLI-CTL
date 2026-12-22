package system

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/spi"
)

// CTLService is the control service's unit as the system module drives it
// ("" Unit: no control service is configured).
type CTLService struct {
	Unit  string
	Units spi.UnitControl
	// Key is its master key on the machine (rekey, promotion).
	Key MasterKey
}

// ctlRestart restarts the control service with the receipt first (see
// module.SelfRestart): a web request arrives through the control service
// itself, so restarting before replying would cut the reply.
func (m *Module) ctlRestart(c *module.Call) (any, error) {
	unit := m.CTL.Unit
	if unit == "" {
		return nil, fault.User(fault.Unsupported, "err.detail.host.control_service_configured_units_control", nil, "no control service is configured (units.control)")
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSystemControlRestart), unit, c.Subject.UID, nil, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	if err := op.Prepared(c.Ctx); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	return m.restartReceipt(c, op, api.Result("result.system.restart", "unit", unit))
}
