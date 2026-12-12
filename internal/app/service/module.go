// Package service implements the service use cases on the service
// contract: managed services (create → install → lifecycle → uninstall →
// delete), adoption of external units, registrations, backups and
// status. Run-as and sandbox exceptions are approved in the sub-package
// approval; the read model of records is Catalog. It drives runtimes only through
// port.Backend; it never touches units or unit files directly.
package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{
	Module:   "service",
	Owns:     []string{"ServiceRepo", "OriginalRepo"},
	Requires: []module.Name{"service.catalog", "approval.forgetter", "secret.resolver", "reconcile.observer"},
	Provides: []module.Name{"service.redeliverer"},
	Emits:    []string{"service"},
}

// Repo is what the module persists: service records and the originals
// of adopted units.
type Repo interface {
	port.ServiceRepo
	port.OriginalRepo
}

// Forgetter deletes a service's approvals in the deleting commit.
type Forgetter interface {
	Forget(name string) journal.Change
}

// SecretResolver resolves credential references to the encrypted file of
// each credential. override maps a secret name to the file to use instead
// of its current version.
type SecretResolver interface {
	Paths(ctx context.Context, creds []svc.Credential, override map[string]string) (map[string]string, error)
}

// DriftObserver compares records with the live state (for status/list).
type DriftObserver interface {
	DriftFields(ctx context.Context, recs []svc.Record, approvals map[string][]string) (map[string][]string, error)
}

// Module is the service use-case module.
type Module struct {
	Env       module.Env
	Store     port.UnitOfWork[Repo]
	Journal   journal.Scope[Repo]
	Backends  port.Backends
	Files     port.Files
	Directory port.Directory
	Dropped   port.Dropped
	Ports     port.Ports
	HostUnits port.UnitObserver
	Drift     DriftObserver
	Secrets   SecretResolver
	Catalog   *Catalog
	Approvals Forgetter
}

// Ops is the module's operation table. Every write rolls back an
// unfinished operation; undo material is complete before each side
// effect, so rollback restores the previous live state.
func (m *Module) Ops() []module.OpDef {
	one, none := m.resource, module.NoResource
	svcOp, pub, admin := access.ServiceOp, access.PublicRead, access.AdminOnly
	r, j := module.Read, module.Journaled
	return []module.OpDef{
		{Op: api.OpServiceCreate, Class: svcOp, Effect: j, Confirm: module.ConfirmClick, Resource: m.createResource, Handler: m.create},
		{Op: api.OpServiceUpdate, Class: svcOp, Effect: j, Confirm: module.ConfirmClick, Resource: m.updateResource, Handler: m.update},
		{Op: api.OpServiceSetDesired, Class: svcOp, Effect: j, Confirm: module.ConfirmClick, Resource: one, Handler: m.setDesired},
		{Op: api.OpServiceDelete, Class: svcOp, Effect: j, Confirm: module.ConfirmHold, Resource: one, Handler: m.delete},
		{Op: api.OpServiceInstall, Class: svcOp, Effect: j, Confirm: module.ConfirmClick, Resource: one, Handler: m.install},
		{Op: api.OpServiceStart, Class: svcOp, Effect: j, Confirm: module.ConfirmClick, Resource: one, Handler: m.lifecycle(api.OpServiceStart)},
		{Op: api.OpServiceStop, Class: svcOp, Effect: j, Confirm: module.ConfirmClick, Resource: one, Handler: m.lifecycle(api.OpServiceStop)},
		{Op: api.OpServiceRestart, Class: svcOp, Effect: j, Confirm: module.ConfirmClick, Resource: one, Handler: m.lifecycle(api.OpServiceRestart)},
		{Op: api.OpServiceEnable, Class: svcOp, Effect: j, Confirm: module.ConfirmClick, Resource: one, Handler: m.lifecycle(api.OpServiceEnable)},
		{Op: api.OpServiceDisable, Class: svcOp, Effect: j, Confirm: module.ConfirmClick, Resource: one, Handler: m.lifecycle(api.OpServiceDisable)},
		{Op: api.OpServiceUninstall, Class: svcOp, Effect: j, Confirm: module.ConfirmClick, Resource: one, Handler: m.uninstall},
		{Op: api.OpServiceBackup, Class: svcOp, Effect: j, Confirm: module.ConfirmClick, Resource: one, Handler: m.backup},
		{Op: api.OpServiceList, Class: pub, Effect: r, Resource: none, Handler: m.list},
		{Op: api.OpServiceShow, Class: pub, Effect: r, Resource: one, Handler: m.show},
		{Op: api.OpServiceStatus, Class: pub, Effect: r, Resource: one, Handler: m.status},
		{Op: api.OpServiceLogs, Class: pub, Effect: r, Resource: one, Handler: m.logs},
		{Op: api.OpServiceUnit, Class: admin, Effect: r, Resource: one, Handler: m.unit},
		{Op: api.OpServiceAdopt, Class: admin, Effect: j, Confirm: module.ConfirmClick, Resource: one, Handler: m.adopt},
		{Op: api.OpServiceRestore, Class: admin, Effect: j, Confirm: module.ConfirmHold, Resource: one, Handler: m.restore},
		{Op: api.OpServiceRegister, Class: admin, Effect: j, Confirm: module.ConfirmClick, Resource: one, Handler: m.register},
		{Op: api.OpSystemStatus, Class: pub, Effect: r, Resource: none, Handler: m.statusAll},
	}
}

// targetName extracts the service a request is about.
func targetName(params any) string {
	switch p := params.(type) {
	case *api.NameParams:
		return p.Name
	case *api.ServiceLogsParams:
		return p.Name
	case *api.ServiceAdoptParams:
		return p.Name
	case *api.ServiceRegisterParams:
		return p.Name
	case *api.ServiceSetDesiredParams:
		return p.Name
	}
	return ""
}

func (m *Module) resource(ctx context.Context, _ access.Subject, params any) (access.Resource, error) {
	return m.Catalog.Resource(ctx, targetName(params))
}

// createResource adds the facts the proposed contract would have.
func (m *Module) createResource(ctx context.Context, _ access.Subject, params any) (access.Resource, error) {
	p := params.(*api.ServiceCreateParams)
	r, err := m.Catalog.Resource(ctx, p.Name)
	if err != nil {
		return r, err
	}
	s, err := specFromAPI(p.ServiceSpec)
	if err != nil {
		return r, err
	}
	s.Normalize(svc.OriginManaged, m.Env.Ops())
	f := svc.Proposed(s, svc.OriginManaged, nil, 0, m.Env.Ops())
	r.Proposed = &f
	return r, nil
}

// updateResource loads the existing service and adds the facts of the
// replacement contract (approvals carried over: the policy sees whether
// the result is still plain).
func (m *Module) updateResource(ctx context.Context, _ access.Subject, params any) (access.Resource, error) {
	p := params.(*api.ServiceUpdateParams)
	r, err := m.Catalog.Resource(ctx, p.Spec.Name)
	if err != nil || r.Service == nil {
		return r, err
	}
	s, err := specFromAPI(p.Spec)
	if err != nil {
		return r, err
	}
	s.Normalize(r.Service.Origin, m.Env.Ops())
	f := svc.Proposed(s, r.Service.Origin, r.Service.Approvals, r.Service.Revision, m.Env.Ops())
	r.Proposed = &f
	return r, nil
}

func (m *Module) backend(rec svc.Record) (port.Backend, error) {
	return m.Backends.For(rec.Spec.Backend)
}

func (m *Module) load(ctx context.Context, name string) (svc.Record, svc.Approvals, error) {
	if err := validate.ServiceName(name); err != nil {
		return svc.Record{}, nil, err
	}
	rec, err := m.Catalog.Record(ctx, name)
	if errors.Is(err, fault.NotFound) {
		return rec, nil, fault.New(fault.NotFound, "service %s is not registered", name)
	}
	if err != nil {
		return rec, nil, err
	}
	apps, err := m.Catalog.Approvals.Approvals(ctx, name)
	if err != nil {
		return rec, nil, err
	}
	if err := storedSecret(rec); err != nil {
		return rec, apps, err
	}
	return rec, apps, nil
}

// storedSecret refuses a stored contract that carries a plaintext secret
// (written around the API): nothing may act on it or show it until an
// administrator fixes the record by hand.
func storedSecret(rec svc.Record) error {
	var ve *validate.Error
	if err := rec.Spec.Validate(rec.Origin); errors.As(err, &ve) && ve.Unsafe {
		return fault.New(fault.Unsafe, "the stored contract of %s is unsafe (%s); fix the record by hand before using it", rec.Name(), ve.Msg)
	}
	return nil
}

// CheckStored reports stored contracts that carry plaintext secrets
// (startup self-check). It never fails the startup.
func (m *Module) CheckStored(ctx context.Context) error {
	var recs []svc.Record
	if err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		recs, err = tx.ListServices()
		return err
	}); err != nil {
		return err
	}
	for _, r := range recs {
		if err := storedSecret(r); err != nil {
			m.publish(ctx, "service.unsafe_contract", r.Name(), "the stored contract carries a plaintext secret; write operations on it are refused")
		}
	}
	return nil
}

// plain reports whether a service is plain (see service.Facts). It is a
// property of the service used for validation (auto policy) and display,
// never an authorization decision.
func (m *Module) plain(rec svc.Record, apps svc.Approvals) bool {
	return svc.Classify(rec, apps.Kinds(), m.Env.Ops()).Plain
}

// unchanged returns a Begin check that fails if the record moved.
func unchanged(rec svc.Record) func(Repo) error {
	return func(tx Repo) error {
		cur, err := tx.GetService(rec.Name())
		if err != nil {
			return err
		}
		if cur.Revision != rec.Revision {
			return fault.New(fault.Conflict, "service %s changed concurrently (revision %d, expected %d)", rec.Name(), cur.Revision, rec.Revision)
		}
		return nil
	}
}

func (m *Module) opsIDs() (int, int, error) {
	u, err := m.Directory.User(m.Env.OpsUser)
	if err != nil {
		return 0, 0, fmt.Errorf("ops user: %w", err)
	}
	g, err := m.Directory.Group(m.Env.OpsGroup)
	if err != nil {
		return 0, 0, fmt.Errorf("ops group: %w", err)
	}
	return int(u.UID), int(g.GID), nil
}

func (m *Module) publish(ctx context.Context, kind event.Kind, subject, data string) {
	if m.Env.Events != nil {
		m.Env.Events.Publish(ctx, kind, subject, data)
	}
}

func reserved(name string) bool { return name == "airctl" || strings.HasPrefix(name, "airctl-") }
