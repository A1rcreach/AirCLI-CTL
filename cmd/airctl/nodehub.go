package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	ctlwiring "github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// serveNodeHub starts the hub mTLS listener when node_hub.listen is set, and
// a spoke session loop when this service is enrolled.
func serveNodeHub(ctx context.Context, cfg ctlserver.Config, ctl *ctlwiring.App, daemon *ctlserver.Daemon, bg *sync.WaitGroup, log *slog.Logger) error {
	if ctl.Node == nil {
		return nil
	}
	ctl.Node.EnrollDial = ctlserver.BootstrapJoin
	ctl.Node.Plans = daemonPlanApplier{daemon: daemon}
	if daemon != nil {
		ctl.Node.Archives = &nodemod.HostArchives{Link: daemon}
	}
	if cfg.NodeHub != nil && cfg.NodeHub.Listen != "" {
		ln, err := net.Listen("tcp", cfg.NodeHub.Listen)
		if err != nil {
			return fmt.Errorf("node hub listen: %w", err)
		}
		go func() { <-ctx.Done(); _ = ln.Close() }()
		ns := &ctlserver.NodeSession{
			Module:       ctl.Node,
			Log:          log,
			LoadMaterial: ctl.Node.HubMaterial,
		}
		bg.Add(1)
		go func() {
			defer bg.Done()
			if err := ns.Serve(ctx, ln); err != nil {
				log.Error("node hub session", "err", err)
			}
		}()
		log.Info("node hub listening", "addr", cfg.NodeHub.Listen)
	}
	ctl.Node.LocalOp = ctl.Node.MakeLocalOp(ctl.Dispatcher.Execute)
	ctl.Node.SessionStream = ctl.Node.MakeSessionStream(ctl.Dispatcher.Execute)
	ctl.Node.DescribeFacts = ctl.Dispatcher.DescribeLocal
	dial := func(ctx context.Context, endpoint, caPEM, certPEM, keyPEM string) (nodemod.SessionPeer, error) {
		return ctlserver.DialNodeMux(ctx, endpoint, caPEM, certPEM, keyPEM, ids.Random{Clock: clock.System{}}.New)
	}
	ctl.Node.OutboundDial = dial
	bg.Add(1)
	go func() {
		defer bg.Done()
		loop := &nodemod.SpokeLoop{Module: ctl.Node, Dial: dial}
		if err := loop.Run(ctx); err != nil && ctx.Err() == nil {
			log.Error("node spoke loop", "err", err)
		}
	}()
	return nil
}

type daemonPlanApplier struct{ daemon *ctlserver.Daemon }

func (a daemonPlanApplier) ApplySteps(ctx context.Context, key string, steps []api.Step) error {
	if a.daemon == nil {
		return fmt.Errorf("host agent link unavailable")
	}
	st, err := a.daemon.Apply(ctx, api.Plan{Key: key, Subject: "system:node-desired", Target: "node:desired", Steps: steps})
	if err != nil {
		return err
	}
	if st.Error != "" {
		return fmt.Errorf("%s", st.Error)
	}
	return nil
}
