package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/caddy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/procsup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/gateway"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/activation"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/fsx"
	"github.com/A1rcreach/AirCLI-CTL/internal/sandbox"
	"github.com/A1rcreach/AirCLI-CTL/internal/trustpath"
)

// gatewayProcess composes the supervisor and the caddy runtime into the
// gateway module's port.GatewayProcess: the supervisor knows no gateway,
// the runtime no supervision; a generation's Meta is its
// port.GatewayGeneration.
type gatewayProcess struct {
	sup     *procsup.Supervisor
	sandbox sandbox.Landlock
}

// newGatewayProcess is the supervisor of rt's program (its Observer and
// Gate are set once the gateway module exists: attach). It watches the
// program's file for an upgrade; a generation that was handed over gets
// its grace period, then a few seconds more before it is killed.
func newGatewayProcess(rt *caddy.Runtime, sb sandbox.Landlock) *gatewayProcess {
	sup := &procsup.Supervisor{
		Watch: rt.Program,
		Grace: rt.Grace + 5*time.Second,
		Drain: func(ctx context.Context, _ uint64, meta any) error {
			return rt.Drain(ctx, meta.(port.GatewayGeneration))
		},
		Command: func(gen uint64) (procsup.Child, error) {
			// every generation: the file may have been replaced since
			if err := trusted(rt.Program); err != nil {
				return procsup.Child{}, err
			}
			c, err := rt.Command(gen)
			if err != nil {
				return procsup.Child{}, err
			}
			return procsup.Child{Argv: c.Argv, Env: c.Env, Files: c.Files, Meta: c.Generation, Release: c.Release}, nil
		},
		Ready: func(ctx context.Context, _ uint64, meta any) error {
			return rt.Ready(ctx, meta.(port.GatewayGeneration))
		},
		Stderr: os.Stderr,
	}
	return &gatewayProcess{sup: sup, sandbox: sb}
}

// attach makes the gateway module the supervisor's observer and the gate
// of every handover.
func (g *gatewayProcess) attach(m *gateway.Module) {
	g.sup.Observer = m
	g.sup.Gate = func(ctx context.Context, _ uint64, meta any, commit func()) error {
		return m.Gate(ctx, meta.(port.GatewayGeneration), commit)
	}
}

func (g *gatewayProcess) Current() (port.GatewayGeneration, bool) {
	_, pid, meta, ok := g.sup.Current()
	if !ok {
		return port.GatewayGeneration{}, false
	}
	gen := meta.(port.GatewayGeneration)
	gen.PID = pid
	return gen, true
}

func (g *gatewayProcess) Status() port.GatewayProcessStatus {
	st := g.sup.Status()
	out := port.GatewayProcessStatus{Phase: st.Phase, Generation: st.Generation, PID: st.PID, Restarts: st.Restarts, LastExit: st.LastExit, Sandbox: g.sandbox.Describe()}
	if !st.StartedAt.IsZero() {
		out.StartedAt = st.StartedAt.Unix()
	}
	if !st.RetryAt.IsZero() && st.Phase == procsup.PhaseBackoff {
		out.RetryAt = st.RetryAt.Unix()
	}
	return out
}

// gatewayChild is the gateway this service runs: the runtime that drives
// each generation and the process that supervises them.
type gatewayChild struct {
	runtime *caddy.Runtime
	process *gatewayProcess
}

// openGateway prepares the configured gateway (nil: none configured;
// managed is the program AirCreach manages, the default):
// the program's chain is root's, the http and https sockets systemd
// passed (airctl-http.socket, airctl-https.socket) are there, and the
// generations' directory is emptied (a previous run's generations ended
// with it: KillMode=control-group).
func openGateway(cfg ctlserver.Config, managed string, daemon *ctlserver.Daemon) (*gatewayChild, error) {
	g := cfg.Gateway
	if g == nil {
		return nil, nil
	}
	if err := trusted(g.ProgramPath(managed)); err != nil {
		return nil, err
	}
	socks, err := activation.Sockets()
	if err != nil {
		return nil, err
	}
	rt := &caddy.Runtime{Program: g.ProgramPath(managed), Dir: g.GatewayDir(), Grace: g.Grace()}
	for _, s := range socks {
		switch s.Name {
		case "http":
			rt.HTTP = s.File
		case "https":
			rt.HTTPS = s.File
		}
	}
	if rt.HTTP == nil || rt.HTTPS == nil {
		return nil, fmt.Errorf("gateway: systemd passed no http and https sockets (admin install writes airctl-http.socket and airctl-https.socket from web.gateway_listen)")
	}
	if err := os.RemoveAll(rt.Dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(rt.Dir, 0o700); err != nil {
		return nil, err
	}
	rt.Root = func(ctx context.Context) (string, error) {
		h, err := daemon.Host(ctx)
		return h.PlacementRoot, err
	}
	sb := sandbox.Landlock{Self: "/proc/self/exe", Parent: os.Getpid()}
	rt.Sandbox = sb
	return &gatewayChild{runtime: rt, process: newGatewayProcess(rt, sb)}, nil
}

// trusted holds the gateway program to the trust rule (trustpath.Check):
// its whole chain is root's.
func trusted(program string) error {
	lstat := func(p string) (trustpath.PathEntry, error) {
		e, err := fsx.Lstat(p)
		return trustpath.PathEntry(e), err
	}
	if err := trustpath.Check(program, lstat); err != nil {
		return fault.User(fault.SafetyCheck, "err.detail.gateway.program", nil, "gateway.program: %v", err)
	}
	return nil
}
