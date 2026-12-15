package main

import (
	"context"
	"fmt"
	"os"

	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/caddy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/adapter/procsup"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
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

// newGatewayProcess is the supervisor of rt's program (its Observer is
// set once the gateway module exists).
func newGatewayProcess(rt *caddy.Runtime, sb sandbox.Landlock) *gatewayProcess {
	sup := &procsup.Supervisor{
		Command: func(gen uint64) (procsup.Child, error) {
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

// openGateway prepares the configured gateway (nil: none configured):
// the program's chain is root's, the http and https sockets systemd
// passed (airctl-http.socket, airctl-https.socket) are there, and the
// generations' directory is emptied (a previous run's generations ended
// with it: KillMode=control-group).
func openGateway(cfg ctlserver.Config, daemon *ctlserver.Daemon) (*gatewayChild, error) {
	g := cfg.Gateway
	if g == nil {
		return nil, nil
	}
	lstat := func(p string) (trustpath.PathEntry, error) {
		e, err := fsx.Lstat(p)
		return trustpath.PathEntry(e), err
	}
	if err := trustpath.Check(g.Program, lstat); err != nil {
		return nil, fmt.Errorf("gateway.program: %w", err)
	}
	socks, err := activation.Sockets()
	if err != nil {
		return nil, err
	}
	rt := &caddy.Runtime{Program: g.Program, Dir: g.GatewayDir()}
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
