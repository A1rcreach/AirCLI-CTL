package service

import (
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/audit"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// session runs an exec session of service name (service.ext.docker.exec,
// a Session extension): the host agent runs it on a link connection of
// its own (session.exec as this service, authorized here); the client's
// session.input frames go there and its frames come back. The request's
// audit intent opens the session; its result closes it with the
// container, user, command (audit.Command), why it ended,
// the exit code, the bytes each way and the duration. What was typed or
// printed is not recorded.
func (m *Module) session(c *module.Call, name string) (any, error) {
	p, ok := c.Params.(*api.ExecParams)
	if !ok {
		return nil, fault.User(fault.Internal, "err.detail.service.exec_params", map[string]string{"type": fmt.Sprintf("%T", c.Params)}, "exec takes exec params, not %T", c.Params)
	}
	if c.Recv == nil || c.Emit == nil {
		return nil, fault.User(fault.Invalid, "err.detail.service.exec_runs_session_cli_connection_web", nil, "exec runs only as a session (a CLI connection or the web session channel)")
	}
	start := m.Env.Clock.Now()
	container := ""
	fin, err := m.Machine.Exec(c.Ctx, api.ExecCall{Session: c.RequestID, Service: name, Cmd: p.Cmd, User: p.User, TTY: p.TTY, Rows: p.Rows, Cols: p.Cols},
		c.Recv, func(f api.ExecFrame) error {
			if f.Container != "" {
				container = f.Container
			}
			return c.Emit(f)
		})
	if err != nil {
		return nil, err
	}
	fin.Container = container
	return module.Audited{Result: fin, Detail: sessionDetail(p, fin, m.Env.Clock.Now().Sub(start).Round(1e9).String())}, nil
}

// sessionDetail is the audit summary of a finished session.
func sessionDetail(p *api.ExecParams, f api.ExecFrame, took string) string {
	cmd := audit.Command(p.Cmd)
	user := p.User
	if user == "" {
		user = "(container default)"
	}
	exit := "none"
	if f.Exit != nil {
		exit = fmt.Sprint(*f.Exit)
	}
	return fmt.Sprintf("container %s, user %s, tty %t, cmd %q; ended %s, exit %s, in %d B, out %d B, %s",
		f.Container, user, p.TTY, cmd, f.Ended, exit, f.BytesIn, f.BytesOut, took)
}
