package service

import (
	"context"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/hostcap"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
)

// requireRecordHostCapabilityReady checks the live probe for the service's
// own runtime kind on the target server.
func (m *Module) requireRecordHostCapabilityReady(ctx context.Context, rec svc.Record) error {
	return m.requireHostCapabilityReady(ctx, string(rec.Spec.Runtime.Kind))
}

// requireHostCapabilityReady checks the live probe on the target server
// (NodeLocal ops already execute there). Declaration is the runtime kind on
// the extension descriptor or the service record — one gate, not a hand-written
// check in every handler body.
func (m *Module) requireHostCapabilityReady(ctx context.Context, kind string) error {
	rs, err := m.Machine.Runtimes(ctx)
	if err != nil {
		return err
	}
	return hostcap.RequireReady(snapshotFromRuntimeList(rs), kind)
}

func snapshotFromRuntimeList(rs api.RuntimeListResult) hostcap.Snapshot {
	byKind := make(map[string]hostcap.Probe, len(rs.Runtimes))
	for kind, st := range rs.Runtimes {
		byKind[kind] = hostcap.Probe{
			State: st.State, Version: st.Version,
			Endpoint: st.Endpoint, Flavor: st.Flavor,
			ReasonKey: st.Reason.Key, ReasonArgs: st.Reason.Args,
		}
	}
	return hostcap.SnapshotFromProbes(byKind)
}
