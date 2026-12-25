// Package service is the control service's service module: the contracts of
// managed services, adoptions of external units and registrations, with
// their privilege grants, kept in ctl.db. A change to the machine is
// rendered here (control/domain/unit) and sent to the host agent as one plan
// per request; every write also re-registers the service's machine facts
// (service.register / service.forget), so the host agent's registry follows
// the record. The record itself is committed after the plan (pending
// change, control/app/machine): business data and machine never disagree.
package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/reconcile"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/runtimes"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Repo is what the module persists: service records and grants, and
// the pending changes it finishes.
type Repo interface {
	port.ServiceRepo
	port.ConfigVersionRepo
	port.PendingRepo
	port.EventRepo
	// GetSecret reads the current version of a credential's secret
	// (control/app/secret owns the table).
	GetSecret(name string) (port.SecretMeta, error)
	// ListRedeliveries and DeleteRedelivery work the re-delivery queue a
	// rotation fills (port.Redelivery).
	ListRedeliveries() ([]port.Redelivery, error)
	DeleteRedelivery(r port.Redelivery) error
	// ListDrift reads what the last reconcile pass observed per service:
	// when its runtime phase last changed (control/app/reconcile owns
	// the table).
	ListDrift() ([]reconcile.State, error)
}

// Machine reads what the host agent reports.
type Machine interface {
	ServiceState(ctx context.Context, p api.StateServiceParams) (api.StateServiceResult, error)
	UnitState(ctx context.Context, p api.StateUnitsParams) (api.StateUnitsResult, error)
	Logs(ctx context.Context, p api.StateLogsParams) (api.LogsResult, error)
	Stats(ctx context.Context, p api.StateStatsParams) (api.Sample, error)
	Collect(ctx context.Context, p api.StateCollectParams) (api.StateCollectResult, error)
	Candidates(ctx context.Context) (api.CandidatesResult, error)
	Object(ctx context.Context, p api.StateObjectParams) (api.StateObjectResult, error)
	Process(ctx context.Context, p api.StateProcessParams) (api.ProcessSnapshot, error)
	Ext(ctx context.Context, p api.ExtCall) (api.ExtAnswer, error)
	// Runtimes is the live host-capability probe (state.runtimes); used to
	// RequireReady before service-scope extensions and lifecycle acts that
	// need the service's runtime engine on the target server.
	Runtimes(ctx context.Context) (api.RuntimeListResult, error)
	// Host is the host agent's fixed layout (state.host; the Machine may
	// keep it).
	Host(ctx context.Context) (api.StateHostResult, error)
	// Roots are the service roots as configured now (state.roots; read
	// per use case, never kept).
	Roots(ctx context.Context) (api.StateRootsResult, error)
	// Exec runs an exec session (session.exec): input recv gives goes to
	// it, each streamed frame to emit; it answers the final frame.
	Exec(ctx context.Context, call api.ExecCall, recv func() (api.SessionInput, error), emit func(api.ExecFrame) error) (api.ExecFrame, error)
}

// Plans sends a request's plan (control/app/machine.Planner).
type Plans interface {
	Change(c *module.Call, f module.Finisher, kind string, data []byte, subject string, revision int64, steps ...api.Step) (api.PlanStatus, error)
}

// Events publishes business events after a change committed.
type Events = module.TransactionalEvents

// RestoreConfirmReporter tells the hub that a remapped service.restore finished
// for a staged cross-node archive (node.ReportRestoreConfirm).
type RestoreConfirmReporter interface {
	ReportRestoreConfirm(ctx context.Context, jobID, service, archive, contentSHA string, ok bool, errMsg string) error
}

// Builtin is one of airctl's own services (service.builtin.list): the
// catalogue is business data; its unit is the one the host agent is
// configured with (state.host).
type Builtin struct {
	Name   string
	Manage string // the commands of the module that manages it
}

// Builtins are airctl's own services.
var Builtins = []Builtin{
	{Name: "control", Manage: "airctl system control restart"},
}

// Module is the service module of the control plane.
type Module struct {
	Env     module.Env
	Store   port.UnitOfWork[Repo]
	Planner Plans
	Machine Machine
	Events  Events
	// Notifier tells the admins of a failed re-delivery, once per
	// service, secret and version (control/app/notify).
	Notifier Notifier
	// Requests runs the module's own re-deliveries (service.redeliver as
	// the rotation's principal).
	Requests module.Requests
	// RestoreConfirm reports cross-node restore confirm to the node hub.
	RestoreConfirm RestoreConfirmReporter
	// Backups executes unified ACBK service.backup and service.restore.
	Backups port.ServiceBackupRunner
	// wake asks the re-delivery loop (Run) for a pass
	once sync.Once
	wake chan struct{}
}

// Kind is the kind of the module's pending changes.
const Kind = "service"

// Name is the module name.
func (m *Module) Name() string { return "service" }

// Ops is the module's operation table.
func (m *Module) Ops() []module.OpDef {
	one, none := m.resource, module.NoResource
	auth := api.OpMeta{Mode: api.ModeAuthorized}
	explicit := api.OpMeta{Mode: api.ModeAuthorized, ExplicitOnly: true}
	internal := api.OpMeta{Mode: api.ModeInternal}
	r, w := module.Read, module.Write
	standard, critical := api.ConfirmStandard, api.ConfirmCritical
	return append([]module.OpDef{
		module.Typed(module.OpDef{Op: api.OpServiceCreate, Meta: auth, Effect: w, Confirm: standard, Resource: module.TypedResourceLoader(m.createResource)}, m.create),
		module.Typed(module.OpDef{Op: api.OpServiceRedeliver, Meta: internal, Effect: w, Confirm: standard, Resource: module.TypedResourceLoader(m.redeliverResource), HostCap: module.TypedHostCap(m.redeliverRuntimeHostCap)}, m.redeliverOne),
		module.Typed(module.OpDef{Op: api.OpServiceDiscoverySync, Meta: internal, Effect: w, Confirm: standard, Resource: one}, m.syncDiscovered),
		module.Typed(module.OpDef{Op: api.OpServiceUpdate, Meta: auth, Effect: w, Confirm: standard, Resource: module.TypedResourceLoader(m.updateResource)}, m.update),
		module.Typed(module.OpDef{Op: api.OpServiceDesiredStateSet, Meta: auth, Effect: w, Confirm: standard, Resource: one}, m.setDesired),
		module.Typed(module.OpDef{Op: api.OpServiceDelete, Meta: auth, Effect: w, Confirm: critical, Resource: one}, m.delete),
		module.Typed(module.OpDef{Op: api.OpServiceInstall, Meta: auth, Effect: w, Confirm: standard, Resource: one, HostCap: m.installRuntimeHostCap}, m.install),
		module.Typed(module.OpDef{Op: api.OpServiceStart, Meta: auth, Effect: w, Confirm: standard, Resource: one, HostCap: m.serviceRuntimeHostCap}, m.lifecycle(api.OpServiceStart)),
		module.Typed(module.OpDef{Op: api.OpServiceStop, Meta: auth, Effect: w, Confirm: standard, Resource: one, HostCap: m.serviceRuntimeHostCap}, m.lifecycle(api.OpServiceStop)),
		module.Typed(module.OpDef{Op: api.OpServiceRestart, Meta: auth, Effect: w, Confirm: standard, Resource: one, HostCap: m.serviceRuntimeHostCap}, m.lifecycle(api.OpServiceRestart)),
		module.Typed(module.OpDef{Op: api.OpServiceReload, Meta: auth, Effect: w, Confirm: standard, Resource: one, HostCap: m.serviceRuntimeHostCap}, m.lifecycle(api.OpServiceReload)),
		module.Typed(module.OpDef{Op: api.OpServiceEnable, Meta: auth, Effect: w, Confirm: standard, Resource: one, HostCap: m.serviceRuntimeHostCap}, m.lifecycle(api.OpServiceEnable)),
		module.Typed(module.OpDef{Op: api.OpServiceDisable, Meta: auth, Effect: w, Confirm: standard, Resource: one, HostCap: m.serviceRuntimeHostCap}, m.lifecycle(api.OpServiceDisable)),
		module.Typed(module.OpDef{Op: api.OpServiceUninstall, Meta: auth, Effect: w, Confirm: standard, Resource: one, HostCap: m.serviceRuntimeHostCap}, m.uninstall),
		module.Typed(module.OpDef{Op: api.OpServiceBackup, Meta: auth, Effect: w, Confirm: standard, Resource: one, HostCap: m.backupRuntimeHostCap}, m.backup),
		module.Typed(module.OpDef{Op: api.OpServiceList, Meta: auth, Effect: r, Resource: none, ListFilter: m.serviceItems()}, m.list),
		module.Typed(module.OpDef{Op: api.OpServiceShow, Meta: auth, Effect: r, Resource: one, Fields: []string{"id", "info", "spec", "monitor", "plain", "grants", "artifact_digest", "stale", "expected"}}, m.show),
		module.Typed(module.OpDef{Op: api.OpServiceExport, Meta: auth, Effect: r, Resource: one}, m.export),
		module.Typed(module.OpDef{Op: api.OpServiceStatus, Meta: auth, Effect: r, Resource: one}, m.status),
		module.Typed(module.OpDef{Op: api.OpServiceLogs, Meta: auth, Effect: r, Resource: one}, m.logs),
		module.Typed(module.OpDef{Op: api.OpServiceStats, Meta: auth, Effect: r, Resource: one}, m.stats),
		module.Typed(module.OpDef{Op: api.OpServiceCandidates, Meta: explicit, Effect: r, Resource: none, ListFilter: m.candidateItems()}, m.candidates),
		module.Typed(module.OpDef{Op: api.OpServiceBuiltinList, Meta: auth, Effect: r, Resource: none}, m.builtinList),
		module.Typed(module.OpDef{Op: api.OpServiceUnit, Meta: auth, Effect: r, Resource: one}, m.unit),
		module.Typed(module.OpDef{Op: api.OpServiceAdopt, Meta: explicit, Effect: w, Confirm: critical, Resource: one}, m.adopt),
		module.Typed(module.OpDef{Op: api.OpServiceRegister, Meta: explicit, Effect: w, Confirm: standard, Resource: one}, m.register),
		module.Typed(module.OpDef{Op: api.OpServiceRunAsGrant, Meta: explicit, Effect: w, Confirm: critical, Resource: one}, m.grantRunAs),
		module.Typed(module.OpDef{Op: api.OpServiceRunAsRevoke, Meta: explicit, Effect: w, Confirm: critical, Resource: one}, m.revoke(svc.GrantRunAs)),
		module.Typed(module.OpDef{Op: api.OpServiceSandboxGrant, Meta: explicit, Effect: w, Confirm: critical, Resource: one}, m.grantSandbox),
		module.Typed(module.OpDef{Op: api.OpServiceSandboxRevoke, Meta: explicit, Effect: w, Confirm: critical, Resource: one}, m.revoke(svc.GrantSandbox)),
		module.Typed(module.OpDef{Op: api.OpSystemStatus, Meta: auth, Effect: r, Resource: none, ListFilter: m.statusItems()}, m.statusAll),
		module.Typed(module.OpDef{Op: api.OpServiceRestore, Meta: auth, Effect: w, Confirm: critical, Resource: one, HostCap: m.serviceRuntimeHostCap}, m.restore),
		module.Typed(module.OpDef{Op: api.OpServiceTemplateList, Meta: auth, Effect: r, Resource: none}, m.templateList),
		module.Typed(module.OpDef{Op: api.OpServiceComposeHistory, Meta: auth, Effect: r, Resource: one}, m.composeHistory),
		module.Typed(module.OpDef{Op: api.OpServiceComposeShow, Meta: auth, Effect: r, Resource: one}, m.composeShow),
		module.Typed(module.OpDef{Op: api.OpServiceComposeImport, Meta: auth, Effect: w, Confirm: standard, Resource: one, HostCap: module.RequireHostCap(runtimes.Docker)}, m.composeImport),
		module.Typed(module.OpDef{Op: api.OpServiceComposePreview, Meta: auth, Effect: r, Resource: one}, m.composePreview),
		module.Typed(module.OpDef{Op: api.OpServiceComposeSet, Meta: auth, Effect: w, Confirm: critical, Resource: one, HostCap: m.serviceRuntimeHostCap}, m.composeSet),
		module.Typed(module.OpDef{Op: api.OpServiceUnitHistory, Meta: auth, Effect: r, Resource: one}, m.unitHistory),
		module.Typed(module.OpDef{Op: api.OpServiceUnitShow, Meta: auth, Effect: r, Resource: one}, m.unitShow),
		module.Typed(module.OpDef{Op: api.OpServiceUnitPreview, Meta: auth, Effect: r, Resource: one}, m.unitPreview),
		module.Typed(module.OpDef{Op: api.OpServiceUnitApply, Meta: auth, Effect: w, Confirm: critical, Resource: one, HostCap: m.serviceRuntimeHostCap}, m.unitApply),
	}, m.extOps()...)
}

// targetName extracts the service a request is about.
func targetName(params any) string {
	switch p := params.(type) {
	case *api.NameParams:
		return p.Name
	case *api.ExtServiceParams:
		return p.Name
	case *api.ServiceDiscoverySyncParams:
		return p.Service
	case *api.ExtKillParams:
		return p.Name
	case *api.ExtRemoveParams:
		return p.Name
	case *api.ExtRecreateParams:
		return p.Name
	case *api.ExtKubeScaleParams:
		return p.Name
	case *api.ExtKubeRollbackParams:
		return p.Name
	case *api.ExecParams:
		return p.Name
	case *api.ServiceConfigHistoryParams:
		return p.Name
	case *api.ServiceConfigShowParams:
		return p.Name
	case *api.ComposePreviewParams:
		return p.Name
	case *api.UnitPreviewParams:
		return p.Name
	case *api.UnitApplyParams:
		return p.Name
	case *api.ServiceBackupParams:
		return p.Name
	case *api.ServiceRestoreParams:
		return p.Name
	case *api.ComposeImportParams:
		return p.Name
	case *api.ComposeSetParams:
		return p.Name
	case *api.ExtNetworkConnectParams:
		return p.Name
	case *api.ExtNetworkDisconnectParams:
		return p.Name
	case *api.ServiceUninstallParams:
		return p.Name
	case *api.ServiceLogsParams:
		return p.Name
	case *api.ServiceAdoptParams:
		return p.Name
	case *api.ServiceRegisterParams:
		return p.Name
	case *api.ServiceSetDesiredParams:
		return p.Name
	case *api.GrantRunAsParams:
		return p.Name
	case *api.GrantSandboxParams:
		return p.Name
	}
	return ""
}

// layout is the machine as one use case reads it: the host agent's
// fixed layout (state.host, kept by the Machine) and a snapshot of the
// service roots taken for this use case (state.roots, read live: an
// admin changes them at any time). svc.Roots is the one place a service
// directory and the default home come from.
type layout struct {
	api.StateHostResult
	Roots svc.Roots
}

// defaults are what normalizing a contract fills from the machine.
func (l layout) defaults() svc.Defaults {
	return svc.Defaults{Ops: l.ops(), Home: l.Roots.DefaultHome()}
}

// ops is the ops identity plain services run as.
func (l layout) ops() svc.Identity { return svc.Identity{User: l.OpsUser, Group: l.OpsGroup} }

// ops is the ops identity plain services run as (the host agent's fixed
// layout; no service roots read).
func (m *Module) ops(ctx context.Context) (svc.Identity, error) {
	h, err := m.Machine.Host(ctx)
	if err != nil {
		return svc.Identity{}, err
	}
	return layout{StateHostResult: h}.ops(), nil
}

// layout reads the fixed layout and the service roots as configured now.
func (m *Module) layout(ctx context.Context) (layout, error) {
	h, err := m.Machine.Host(ctx)
	if err != nil {
		return layout{}, err
	}
	rs, err := m.Machine.Roots(ctx)
	if err != nil {
		return layout{}, err
	}
	return layout{StateHostResult: h, Roots: rootsFromAPI(rs.Roots)}, nil
}

// rootsFromAPI is the host agent's roots as the contract reads them.
func rootsFromAPI(rs []api.ServiceRoot) svc.Roots {
	out := make(svc.Roots, 0, len(rs))
	for _, r := range rs {
		out = append(out, svc.Root{Name: r.Name, Path: r.Path, Pattern: r.Pattern, Managed: r.Mode == modeManaged,
			MonitorDefault: r.MonitorDefault, Default: r.Default})
	}
	return out
}

// modeManaged is the wire mode of a managed service root.
const modeManaged = "managed"

// Resource is the policy resource of one service from its record (for a
// forwarded operation on a service: monitor.check).
func (m *Module) Resource(ctx context.Context, name string) (module.Resource, error) {
	return m.facts(ctx, name)
}

// factsWithRecord builds the policy resource and classified facts of one service.
func (m *Module) factsWithRecord(ctx context.Context, name string) (module.Resource, *svc.Facts, error) {
	if name == "" {
		return module.NamedResource(module.Service, ""), nil, nil
	}
	if err := validate.ServiceName(name); err != nil {
		return module.NamedResource(module.Service, name), nil, err
	}
	var rec svc.Record
	var apps svc.Grants
	err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		if rec, err = tx.GetService(name); err != nil {
			return err
		}
		apps, err = tx.Grants(name)
		return err
	})
	if errors.Is(err, fault.NotFound) {
		return module.NamedResource(module.Service, name), nil, nil
	}
	if err != nil {
		return module.NamedResource(module.Service, name), nil, err
	}
	ops, err := m.ops(ctx)
	if err != nil {
		return module.NamedResource(module.Service, name), nil, err
	}
	f := svc.Classify(rec, apps.Kinds(), ops)
	r := module.WithAttrs(module.Service, name, factAttrs(f))
	r.Revision = rec.Revision
	return r, &f, nil
}

// facts builds the policy resource of one service from its record.
func (m *Module) facts(ctx context.Context, name string) (module.Resource, error) {
	r, _, err := m.factsWithRecord(ctx, name)
	return r, err
}

func (m *Module) resource(ctx context.Context, _ module.Caller, params any) (module.Resource, error) {
	return m.facts(ctx, targetName(params))
}

// createResource adds the facts the proposed contract would have. Policy sees
// both existing and proposed AttrSets in one Decide: allow must satisfy both,
// deny matching either rejects the request.
func (m *Module) createResource(ctx context.Context, _ module.Caller, p *api.ServiceCreateParams) (module.Resource, error) {
	r, existing, err := m.factsWithRecord(ctx, p.Name)
	if err != nil {
		return r, err
	}
	s, err := specFromAPI(p.ServiceSpec)
	if err != nil {
		return r, err
	}
	h, err := m.layout(ctx)
	if err != nil {
		return r, err
	}
	ops := h.ops()
	s.Normalize(svc.OriginManaged, h.defaults())
	f := svc.Proposed(s, svc.OriginManaged, nil, ops)
	if existing == nil {
		return module.WithAttrs(module.Service, p.Name, factAttrs(f)), nil
	}
	r.AppendState(factAttrs(f))
	return r, nil
}

// updateResource adds the facts of the replacement contract (grants
// carried over: the policy sees whether the result is still plain). Policy
// sees both existing and proposed AttrSets in one Decide: allow must satisfy
// both, deny matching either rejects the request.
func (m *Module) updateResource(ctx context.Context, _ module.Caller, p *api.ServiceUpdateParams) (module.Resource, error) {
	r, existing, err := m.factsWithRecord(ctx, p.Spec.Name)
	if err != nil || existing == nil {
		return r, err
	}
	s, err := specFromAPI(p.Spec)
	if err != nil {
		return r, err
	}
	h, err := m.layout(ctx)
	if err != nil {
		return r, err
	}
	ops := h.ops()
	origin := svc.Origin(existing.Origin)
	s.Normalize(origin, h.defaults())
	f := svc.Proposed(s, origin, existing.Grants, ops)
	r.AppendState(factAttrs(f))
	return r, nil
}

// load reads a record and its grants.
func (m *Module) load(ctx context.Context, name string) (svc.Record, svc.Grants, error) {
	if err := validate.ServiceName(name); err != nil {
		return svc.Record{}, nil, err
	}
	var rec svc.Record
	var apps svc.Grants
	err := m.Store.Read(ctx, func(tx Repo) error {
		var err error
		if rec, err = tx.GetService(name); err != nil {
			return err
		}
		apps, err = tx.Grants(name)
		return err
	})
	if errors.Is(err, fault.NotFound) {
		return rec, nil, fault.User(fault.NotFound, "err.detail.identity.missing", map[string]string{"kind": "service", "name": fmt.Sprint(name)}, "service %s is not registered", name)
	}
	return rec, apps, err
}

// safe refuses a stored contract that does not pass validation as unsafe
// (a plaintext secret, a path outside the service directory): it is
// checked when a write builds on the record and at install, never on a
// read, so one bad record does not break a listing.
func safe(rec svc.Record) error {
	if err := rec.Spec.Validate(rec.Origin); errors.Is(err, fault.SafetyCheck) {
		return fault.User(fault.SafetyCheck, "err.detail.service.stored_contract_unsafe", map[string]string{"name": rec.Name()}, "the stored contract of %s is unsafe (%s); fix it with service update before using it", rec.Name(), err.Error())
	}
	return nil
}

// stale refuses a request decided on another revision of the service.
func serviceExists(c *module.Call) bool { return c.Grant.Resource.Revision > 0 }

func stale(c *module.Call, rec svc.Record) error {
	if c.Grant.Resource.Revision != 0 && c.Grant.Resource.Revision != rec.Revision {
		return fault.User(fault.Conflict, "err.detail.service.service_changed_request_decided_revision_decided", map[string]string{"service": fmt.Sprint(rec.Name()), "revision": fmt.Sprint(rec.Revision), "value": fmt.Sprint(c.Grant.Resource.Revision)}, "service %s changed while the request was decided (revision %d, decided on %d)", rec.Name(), rec.Revision, c.Grant.Resource.Revision)
	}
	return nil
}

// publish announces a committed change (reconcile reacts to it through
// the merged stream's subscription, not through this module).
func (m *Module) publish(ctx context.Context, kind, subject, data string) {
	if m.Events != nil {
		m.Events.Publish(ctx, kind, subject, data)
	}
}

func reserved(name string) bool { return name == "airctl" || strings.HasPrefix(name, "airctl-") }

// redeliverResource loads the facts of the service a re-delivery is about.
func (m *Module) redeliverResource(ctx context.Context, _ module.Caller, p *api.ServiceRedeliverParams) (module.Resource, error) {
	return m.facts(ctx, p.Service)
}

// Notifier stores a notification once per dedupe key (control/app/notify).
type Notifier = module.Notifier

// ServiceFacts batch-loads full classified module.Resource facts for the named
// services in a single read transaction (missing records are omitted fail-closed).
func (m *Module) ServiceFacts(ctx context.Context, names []string) ([]module.ItemFact, error) {
	if len(names) == 0 {
		return nil, nil
	}
	recs, apps, err := m.records(ctx)
	if err != nil {
		return nil, err
	}
	ops, err := m.ops(ctx)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]svc.Record, len(recs))
	for _, rec := range recs {
		byName[rec.Name()] = rec
	}
	seen := make(map[string]bool, len(names))
	out := make([]module.ItemFact, 0, len(names))
	for _, name := range names {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		rec, ok := byName[name]
		if !ok {
			// Record missing or disappeared between listing and filtering: fail closed.
			continue
		}
		r := module.WithAttrs(module.Service, rec.Name(), factAttrs(svc.Classify(rec, apps[rec.Name()].Kinds(), ops)))
		r.Revision = rec.Revision
		out = append(out, module.ItemFact{Name: rec.Name(), Resource: r})
	}
	return out, nil
}

func (m *Module) loadServiceFacts(ctx context.Context, infos []api.ServiceInfo) ([]module.ItemFact, error) {
	if len(infos) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(infos))
	for _, s := range infos {
		names = append(names, s.Name)
	}
	return m.ServiceFacts(ctx, names)
}

func (m *Module) candidateItems() *module.ListFilter {
	return &module.ListFilter{
		ItemScope: module.ItemScope{
			Op:     api.OpServiceShow,
			Kind:   module.Service,
			NoOpen: true,
		},
		Names: func(res any) []string {
			r, _ := res.(api.CandidatesResult)
			var names []string
			seen := map[string]bool{}
			for _, x := range r.Candidates {
				if x.Service != "" && !seen[x.Service] {
					seen[x.Service] = true
					names = append(names, x.Service)
				}
			}
			return names
		},
		LoadFacts: func(ctx context.Context, res any) ([]module.ItemFact, error) {
			r, _ := res.(api.CandidatesResult)
			var names []string
			for _, x := range r.Candidates {
				if x.Service != "" {
					names = append(names, x.Service)
				}
			}
			return m.ServiceFacts(ctx, names)
		},
		Keep: func(res any, keep func(string) bool) any {
			r, _ := res.(api.CandidatesResult)
			out := make([]api.Candidate, 0, len(r.Candidates))
			for _, x := range r.Candidates {
				if x.Service == "" || keep(x.Service) {
					out = append(out, x)
				}
			}
			r.Candidates = out
			return r
		},
	}
}

func (m *Module) serviceItems() *module.ListFilter {
	return module.FieldItemsWithFacts(
		api.OpServiceShow,
		module.Service,
		func(r api.ServiceListResult) []api.ServiceInfo { return r.Services },
		func(r api.ServiceListResult, kept []api.ServiceInfo) api.ServiceListResult {
			r.Services = kept
			return r
		},
		func(s api.ServiceInfo) string { return s.Name },
		m.loadServiceFacts,
	)
}

func (m *Module) statusItems() *module.ListFilter {
	return module.FieldItemsWithFacts(
		api.OpServiceShow,
		module.Service,
		func(r api.StatusResult) []api.ServiceInfo { return r.Services },
		func(r api.StatusResult, kept []api.ServiceInfo) api.StatusResult {
			allowedPorts := map[int]bool{}
			for _, s := range kept {
				for _, p := range s.ListeningPorts {
					allowedPorts[p] = true
				}
			}
			filteredPorts := make([]int, 0, len(r.Ports))
			for _, p := range r.Ports {
				if allowedPorts[p] {
					filteredPorts = append(filteredPorts, p)
				}
			}
			r.Services = kept
			r.Ports = filteredPorts
			return r
		},
		func(s api.ServiceInfo) string { return s.Name },
		m.loadServiceFacts,
	)
}
