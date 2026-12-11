// Package service implements the service use cases: managed services
// (create → install → lifecycle → uninstall → delete), adoption of external
// units, registrations, run-as/sandbox exceptions, backups and status.
package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/kit"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Module is the service use-case module.
type Module struct {
	Env       kit.Env
	Store     port.Store
	Journal   *journal.Journal
	Units     port.Units
	UnitFiles port.UnitFiles
	Files     port.Files
	Accounts  port.Accounts
	Dropped   port.Dropped
	Ports     port.Ports
	// Drift returns the drifted fields per service (wired to the
	// reconcile module by the composition root).
	Drift func(ctx context.Context) (map[string][]string, error)
}

// Defs returns the module's operations.
func (m *Module) Defs() []kit.OpDef {
	one := m.resource
	return []kit.OpDef{
		{Op: api.OpServiceCreate, Resource: m.createResource, Handler: m.create},
		{Op: api.OpServiceDelete, Resource: one, Handler: m.delete},
		{Op: api.OpServiceInstall, Resource: one, Handler: m.install},
		{Op: api.OpServiceStart, Resource: one, Handler: m.lifecycle(api.OpServiceStart)},
		{Op: api.OpServiceStop, Resource: one, Handler: m.lifecycle(api.OpServiceStop)},
		{Op: api.OpServiceRestart, Resource: one, Handler: m.lifecycle(api.OpServiceRestart)},
		{Op: api.OpServiceDisable, Resource: one, Handler: m.lifecycle(api.OpServiceDisable)},
		{Op: api.OpServiceUninstall, Resource: one, Handler: m.uninstall},
		{Op: api.OpServiceList, Resource: kit.NoResource, Handler: m.list},
		{Op: api.OpServiceStatus, Resource: one, Handler: m.status},
		{Op: api.OpServiceLogs, Resource: one, Handler: m.logs},
		{Op: api.OpServiceUnit, Resource: one, Handler: m.unit},
		{Op: api.OpServiceBackup, Resource: one, Handler: m.backup},
		{Op: api.OpServiceAdopt, Resource: one, Handler: m.adopt},
		{Op: api.OpServiceRestore, Resource: one, Handler: m.restore},
		{Op: api.OpServiceRegister, Resource: one, Handler: m.register},
		{Op: api.OpServiceApproveRunAs, Resource: one, Handler: m.approveRunAs},
		{Op: api.OpServiceRevokeRunAs, Resource: one, Handler: m.revoke(svc.ApprovalRunAs)},
		{Op: api.OpServiceApproveSandbox, Resource: one, Handler: m.approveSandbox},
		{Op: api.OpServiceRevokeSandbox, Resource: one, Handler: m.revoke(svc.ApprovalSandbox)},
		{Op: api.OpServiceSetDesired, Resource: one, Handler: m.setDesired},
		{Op: api.OpStatus, Resource: kit.NoResource, Handler: m.statusAll},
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
	case *api.ApproveRunAsParams:
		return p.Name
	case *api.ApproveSandboxParams:
		return p.Name
	case *api.ServiceSetDesiredParams:
		return p.Name
	}
	return ""
}

func (m *Module) resource(_ context.Context, tx port.Tx, _ access.Subject, params any) (access.Resource, error) {
	return kit.ServiceResource(tx, targetName(params), m.Env.Ops())
}

// createResource adds the facts of the proposed spec: identity carried
// over from an existing record (approved identities are kept), otherwise
// the ops identity; approvals carried over as well.
func (m *Module) createResource(_ context.Context, tx port.Tx, _ access.Subject, params any) (access.Resource, error) {
	p := params.(*api.ServiceCreateParams)
	r, err := kit.ServiceResource(tx, p.Name, m.Env.Ops())
	if err != nil {
		return r, err
	}
	s := svc.Spec{Name: p.Name, Kind: p.Kind}
	var approvals []string
	var revision int64
	if r.Service != nil {
		s.User, s.Group = r.Service.RunUser, r.Service.RunGroup
		approvals, revision = r.Service.Approvals, r.Service.Revision
	}
	s.Normalize(m.Env.OpsUser, m.Env.OpsGroup)
	f := svc.Proposed(s, svc.OriginManaged, approvals, revision, m.Env.Ops())
	r.Proposed = &f
	return r, nil
}

// Recoverers returns recoverers for every write operation of the module.
// Every type rolls back an unfinished operation; undo material is complete
// before each side effect, so rollback restores the previous live state.
func (m *Module) Recoverers() map[string]journal.Recoverer {
	out := map[string]journal.Recoverer{}
	for _, op := range []api.Op{api.OpServiceCreate, api.OpServiceDelete, api.OpServiceInstall, api.OpServiceStart,
		api.OpServiceStop, api.OpServiceRestart, api.OpServiceDisable, api.OpServiceUninstall, api.OpServiceBackup,
		api.OpServiceAdopt, api.OpServiceRestore, api.OpServiceRegister, api.OpServiceApproveRunAs,
		api.OpServiceRevokeRunAs, api.OpServiceApproveSandbox, api.OpServiceRevokeSandbox, api.OpServiceSetDesired} {
		out[string(op)] = journal.Recoverer{}
	}
	return out
}

func unitName(name string) string { return name + ".service" }

func (m *Module) load(ctx context.Context, name string) (svc.Record, map[string]svc.Approval, error) {
	if err := validate.ServiceName(name); err != nil {
		return svc.Record{}, nil, err
	}
	var rec svc.Record
	apps := map[string]svc.Approval{}
	err := m.Store.Read(ctx, func(tx port.Tx) error {
		var err error
		if rec, err = tx.GetService(name); err != nil {
			if errors.Is(err, port.ErrNotFound) {
				return kit.NotFound("service %s is not registered", name)
			}
			return err
		}
		for _, k := range []string{svc.ApprovalRunAs, svc.ApprovalSandbox} {
			a, err := tx.GetApproval(name, k)
			if err == nil {
				apps[k] = a
			} else if !errors.Is(err, port.ErrNotFound) {
				return err
			}
		}
		return nil
	})
	return rec, apps, err
}

// plain reports whether a service is plain (see service.Facts). It is a
// property of the service used for validation (auto policy) and display,
// never an authorization decision.
func (m *Module) plain(rec svc.Record, apps map[string]svc.Approval) bool {
	kinds := make([]string, 0, len(apps))
	for k := range apps {
		kinds = append(kinds, k)
	}
	return svc.Classify(rec, kinds, m.Env.Ops()).Plain
}

// unchanged returns a Begin check that fails if the record moved.
func unchanged(rec svc.Record) func(port.Tx) error {
	return func(tx port.Tx) error {
		cur, err := tx.GetService(rec.Name)
		if err != nil {
			return err
		}
		if cur.Revision != rec.Revision {
			return kit.Conflict("service %s changed concurrently (revision %d, expected %d)", rec.Name, cur.Revision, rec.Revision)
		}
		return nil
	}
}

func (m *Module) opsIDs() (int, int, error) {
	u, err := m.Accounts.User(m.Env.OpsUser)
	if err != nil {
		return 0, 0, fmt.Errorf("ops user: %w", err)
	}
	g, err := m.Accounts.Group(m.Env.OpsGroup)
	if err != nil {
		return 0, 0, fmt.Errorf("ops group: %w", err)
	}
	return int(u.UID), int(g.GID), nil
}

// checkRunAs refuses identities that would make a service root-equivalent.
func (m *Module) checkRunAs(user, group string) error {
	if err := validate.UserName(user, "user"); err != nil {
		return err
	}
	if err := validate.UserName(group, "group"); err != nil {
		return err
	}
	if account.ReservedUsers[user] {
		return kit.Unsafe("user %s is reserved and cannot be a run-as identity", user)
	}
	if account.PrivilegedGroups[group] {
		return kit.Unsafe("group %s is privileged", group)
	}
	u, err := m.Accounts.User(user)
	if err != nil {
		return kit.NotFound("user %s does not exist", user)
	}
	if u.UID == 0 || u.GID == 0 {
		return kit.Unsafe("user %s has uid or primary gid 0", user)
	}
	g, err := m.Accounts.Group(group)
	if err != nil {
		return kit.NotFound("group %s does not exist", group)
	}
	if g.GID == 0 {
		return kit.Unsafe("group %s has gid 0", group)
	}
	groups, err := m.Accounts.GroupsOf(user)
	if err != nil {
		return err
	}
	for _, gn := range groups {
		if account.PrivilegedGroups[gn] {
			return kit.Unsafe("user %s is a member of privileged group %s", user, gn)
		}
	}
	return nil
}

func (m *Module) publish(ctx context.Context, kind, subject, data string) {
	if m.Env.Events != nil {
		m.Env.Events.Publish(ctx, kind, subject, data)
	}
}

func reserved(name string) bool { return name == "airctl" || strings.HasPrefix(name, "airctl-") }
