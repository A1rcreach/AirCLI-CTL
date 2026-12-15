package reconcile

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	dr "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/reconcile"
)

// Records reads the service records and what each means on the machine
// (control/app/service: the service.list and service.show views).
type Records interface {
	ServiceList(ctx context.Context) (api.ServiceListResult, error)
	ServiceShow(ctx context.Context, name string) (api.ServiceShowResult, error)
}

// RecordServices implements Services over the service module's records.
type RecordServices struct{ Records Records }

// Services lists every record with what reconcile compares.
func (l RecordServices) Services(ctx context.Context) ([]Service, error) {
	list, err := l.Records.ServiceList(ctx)
	if err != nil {
		return nil, err
	}
	var out []Service
	for _, si := range list.Services {
		if si.Origin == "" {
			continue // a host unit without a record
		}
		sh, err := l.Records.ServiceShow(ctx, si.Name)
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
	r := dr.Record{Name: in.Name, Origin: in.Origin, Unit: sp.Runtime.Systemd.Unit.Name, Revision: in.Revision,
		Installed: in.Installed, InstalledDigest: sh.Expected.InstalledDigest, RenderDigest: sh.ArtifactDigest, ExecStart: sh.Expected.ExecStart,
		User: sp.Runtime.Systemd.Run.User, Group: sp.Runtime.Systemd.Run.Group, UID: sh.Expected.UID, GID: sh.Expected.GID,
		Desired: dr.Desired{State: sp.Desired.State, Enabled: sp.Desired.Enabled, Policy: sp.Desired.Policy},
		Ports:   sp.Monitor.Ports, Containers: sp.Monitor.Containers, Plain: sh.Plain}
	f := policy.Facts{Name: in.Name, Kind: in.Kind, Origin: in.Origin, Runtime: in.Runtime, RunUser: sp.Runtime.Systemd.Run.User,
		RunGroup: sp.Runtime.Systemd.Run.Group, Hardening: sp.Runtime.Systemd.Unit.Hardening, Approvals: sh.Approvals, Plain: sh.Plain}
	return Service{Record: r, Facts: f}
}
