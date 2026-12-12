package reconcile

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/reconcile"
)

// Records reads service records from the daemon over the link (service.list
// and service.show as the CTL service itself).
type Records interface {
	ServiceList(ctx context.Context) (api.ServiceListResult, error)
	ServiceShow(ctx context.Context, name string) (api.ServiceShowResult, error)
}

// LinkServices is the first implementation of Services: the records still
// live in the daemon. It is replaced when the service module moves to
// ctl.db.
type LinkServices struct{ Daemon Records }

// Services lists every record with what reconcile compares.
func (l LinkServices) Services(ctx context.Context) ([]Service, error) {
	list, err := l.Daemon.ServiceList(ctx)
	if err != nil {
		return nil, err
	}
	var out []Service
	for _, si := range list.Services {
		if si.Origin == "" {
			continue // a host unit without a record
		}
		sh, err := l.Daemon.ServiceShow(ctx, si.Name)
		if err != nil {
			return nil, err
		}
		out = append(out, FromShow(sh))
	}
	return out, nil
}

// FromShow converts a service.show result.
func FromShow(sh api.ServiceShowResult) Service {
	in, sp := sh.Info, sh.Spec
	r := dr.Record{Name: in.Name, Origin: in.Origin, Backend: in.Backend, Unit: in.Unit, Revision: in.Revision,
		Installed: in.Installed, InstalledDigest: sh.Expected.InstalledDigest, ExecStart: sh.Expected.ExecStart,
		User: sp.Run.User, Group: sp.Run.Group, UID: sh.Expected.UID, GID: sh.Expected.GID,
		Desired: dr.Desired{State: sp.Desired.State, Enabled: sp.Desired.Enabled, Policy: sp.Desired.Policy},
		Ports:   sp.Monitor.Ports, Containers: sp.Monitor.Containers, Plain: sh.Plain}
	f := policy.Facts{Name: in.Name, Kind: in.Kind, Origin: in.Origin, Backend: in.Backend, RunUser: sp.Run.User,
		RunGroup: sp.Run.Group, Hardening: sp.Unit.Hardening, Approvals: sh.Approvals, Plain: sh.Plain}
	return Service{Record: r, Facts: f}
}
