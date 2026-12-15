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
		return nil, fault.New(fault.Unsupported, "no control service is configured (web.control_unit)")
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpSystemControlRestart), unit, c.Subject.UID, map[string]string{"unit": unit}, nil)
	if err != nil {
		return nil, err
	}
	c.OpID = op.ID()
	if err := op.Prepared(c.Ctx); err != nil {
		return nil, op.Abort(c.Ctx, err)
	}
	return m.restartReceipt(c, op, "receipt recorded; "+unit+" restarts after this reply")
}
