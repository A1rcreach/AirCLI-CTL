package gateway

import (
	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// unit is the gateway program's systemd unit, or Unsupported when the
// gateway is not configured.
func (m *Module) unit() (string, error) {
	if m.Settings.Unit == "" || m.Units == nil {
		return "", fault.New(fault.Unsupported, "the gateway is not configured (gateway section)")
	}
	return m.Settings.Unit, nil
}

// status is the gateway program's unit state and the stored sites count.
func (m *Module) status(c *module.Call) (any, error) {
	unit, err := m.unit()
	if err != nil {
		return nil, err
	}
	st, err := m.Units.Status(c.Ctx, unit)
	if err != nil {
		return nil, err
	}
	sites, err := m.sites(c.Ctx)
	if err != nil {
		return nil, err
	}
	return api.GatewayStatusResult{Unit: unit, LoadState: st.LoadState, ActiveState: st.ActiveState, SubState: st.SubState,
		MainPID: st.MainPID, NRestarts: st.NRestarts, Sites: len(sites)}, nil
}

// restart restarts the gateway program with the receipt first (see
// module.SelfRestart): the console route runs through the gateway, so a
// web request would lose its reply otherwise. Applying a configuration
// never needs this (gateway apply reloads in place); restart is for a
// gateway that is stuck or had its program upgraded.
func (m *Module) restart(c *module.Call) (any, error) {
	unit, err := m.unit()
	if err != nil {
		return nil, err
	}
	op, err := m.Journal.Begin(c.Ctx, string(api.OpGatewayRestart), unit, c.Subject.UID, map[string]string{"unit": unit}, nil)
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
	restart := module.SelfRestart{Units: m.Units, Unit: unit, Event: "gateway", Title: "gateway restart failed"}
	return module.Receipt{Result: api.RestartReceipt{OpID: op.ID(), Unit: unit, Message: "receipt recorded; " + unit + " restarts after this reply"},
		Then: restart.After(m.Env, op.ID())}, nil
}
