package service

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
)

// lookupRecordForHostCap loads the target service record for a declarative
// OpDef.HostCap resolver. Missing records return ok=false so the handler's
// standard NotFound path runs unchanged.
func (m *Module) lookupRecordForHostCap(ctx context.Context, name string) (svc.Record, bool, error) {
	if name == "" || m.Store == nil {
		return svc.Record{}, false, nil
	}
	rec, _, err := m.load(ctx, name)
	if err != nil {
		if errors.Is(err, fault.NotFound) {
			return svc.Record{}, false, nil
		}
		return svc.Record{}, false, err
	}
	return rec, true, nil
}

// serviceRuntimeHostCap requires the target service's declared runtime engine
// to be ready on the execution node.
func (m *Module) serviceRuntimeHostCap(ctx context.Context, c *module.Call) (string, error) {
	rec, ok, err := m.lookupRecordForHostCap(ctx, targetName(c.Params))
	if err != nil || !ok {
		return "", err
	}
	return string(rec.Spec.Runtime.Kind), nil
}

// installRuntimeHostCap requires the target service's runtime engine when the
// record is installable (managed container or rendering systemd service).
func (m *Module) installRuntimeHostCap(ctx context.Context, c *module.Call) (string, error) {
	rec, ok, err := m.lookupRecordForHostCap(ctx, targetName(c.Params))
	if err != nil || !ok {
		return "", err
	}
	if rec.Origin == svc.OriginRegistered || (!managedContainer(rec) && !rec.Renders()) {
		return "", nil
	}
	return string(rec.Spec.Runtime.Kind), nil
}

// backupRuntimeHostCap requires Docker readiness for container backups; systemd
// directory backups do not invoke the systemd engine and need no capability gate.
func (m *Module) backupRuntimeHostCap(ctx context.Context, c *module.Call) (string, error) {
	rec, ok, err := m.lookupRecordForHostCap(ctx, targetName(c.Params))
	if err != nil || !ok {
		return "", err
	}
	if rec.Spec.Runtime.Docker != nil {
		return runtimes.Docker, nil
	}
	return "", nil
}

// redeliverRuntimeHostCap requires the target service's runtime engine only
// when the queued redelivery will actually render and apply to the host engine.
func (m *Module) redeliverRuntimeHostCap(ctx context.Context, _ *module.Call, p *api.ServiceRedeliverParams) (string, error) {
	rec, found, err := m.lookupRecordForHostCap(ctx, p.Service)
	if err != nil || !found {
		return "", err
	}
	if !rec.Installed || rec.Origin == svc.OriginRegistered || !references(rec.Spec, p.Secret) {
		return "", nil
	}
	return string(rec.Spec.Runtime.Kind), nil
}
