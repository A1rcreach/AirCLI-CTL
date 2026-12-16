package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	nodemod "github.com/A1rcreach/AirCLI-CTL/internal/control/app/node"
	ctlwiring "github.com/A1rcreach/AirCLI-CTL/internal/control/app/wiring"
	ctlserver "github.com/A1rcreach/AirCLI-CTL/internal/control/server"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
)

// serveNodeHub starts the hub mTLS listener when node_hub.listen is set, and
// a spoke session loop when this service is enrolled.
func serveNodeHub(ctx context.Context, cfg ctlserver.Config, ctl *ctlwiring.App, daemon *ctlserver.Daemon, log *slog.Logger) error {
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
			Module: ctl.Node,
			Log:    log,
			LoadMaterial: func(ctx context.Context) (caPEM, certPEM, keyPEM string, err error) {
				err = ctl.Node.Store.Read(ctx, func(r nodemod.Repo) error {
					st, err := r.HubGet()
					if err != nil {
						return err
					}
					if st.Mode != "on" || st.HubServerCertPEM == "" || st.HubServerKeyPEM == "" || st.CACertPEM == "" {
						return fmt.Errorf("hub not enabled or server material missing")
					}
					caPEM, certPEM, keyPEM = st.CACertPEM, st.HubServerCertPEM, st.HubServerKeyPEM
					return nil
				})
				return caPEM, certPEM, keyPEM, err
			},
		}
		go func() {
			if err := ns.Serve(ctx, ln); err != nil {
				log.Error("node hub session", "err", err)
			}
		}()
		log.Info("node hub listening", "addr", cfg.NodeHub.Listen)
	}
	dial := func(ctx context.Context, endpoint, caPEM, certPEM, keyPEM string) (nodemod.SessionPeer, error) {
		c, err := ctlserver.DialNodeSession(ctx, endpoint, caPEM, certPEM, keyPEM)
		if err != nil {
			return nil, err
		}
		return &ctlserver.TLSSessionPeer{Conn: c, NextID: ids.Random{Clock: clock.System{}}.New}, nil
	}
	ctl.Node.OutboundDial = dial
	go func() {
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
