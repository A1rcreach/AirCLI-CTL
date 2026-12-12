// Package approval implements the run-as and sandbox exceptions of the
// service contract: an admin approves the identity or the relaxed
// hardening of exactly the current contract (bound by its digest), and
// app/service refuses to install an exception service without a bound
// approval. It owns the approval table; app/service reads it through
// Reader and deletes a service's approvals in its own commit through
// Forget.
package approval

import (
	"context"
	"errors"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/event"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/journal"
	"github.com/A1rcreach/AirCLI-CTL/internal/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/account"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/validate"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Contract declares the module to the composition root.
var Contract = module.Contract{
	Module:   "approval",
	Owns:     []string{"ApprovalRepo"},
	Requires: []module.Name{"service.catalog", "approval.reader"},
	Provides: []module.Name{"approval.forgetter"},
	Emits:    []string{"service"},
}

// ReaderContract declares the read side other parts use.
var ReaderContract = module.Contract{
	Module:   "approval.reader",
	Provides: []module.Name{"approval.reader"},
}

// Repo is what the module persists.
type Repo = port.ApprovalRepo

// Catalog reads the service records approvals are bound to.
type Catalog interface {
	Record(ctx context.Context, name string) (svc.Record, error)
	Resource(ctx context.Context, name string) (access.Resource, error)
}

// Module is the approval use-case module.
type Module struct {
	Env       module.Env
	Journal   journal.Scope[Repo]
	Catalog   Catalog
	Directory port.Directory
	Approvals *Reader
}

// Ops is the module's operation table. An unfinished approval or
// revocation rolls back (it changed only the approval table).
func (m *Module) Ops() []module.OpDef {
	admin, j := access.AdminOnly, module.Journaled
	return []module.OpDef{
		{Op: api.OpServiceRunAsApprove, Class: admin, Effect: j, Confirm: module.ConfirmHold, Resource: m.resource, Handler: m.approveRunAs},
		{Op: api.OpServiceRunAsRevoke, Class: admin, Effect: j, Confirm: module.ConfirmHold, Resource: m.resource, Handler: m.revoke(svc.ApprovalRunAs)},
		{Op: api.OpServiceSandboxApprove, Class: admin, Effect: j, Confirm: module.ConfirmHold, Resource: m.resource, Handler: m.approveSandbox},
		{Op: api.OpServiceSandboxRevoke, Class: admin, Effect: j, Confirm: module.ConfirmHold, Resource: m.resource, Handler: m.revoke(svc.ApprovalSandbox)},
	}
}

func (m *Module) resource(ctx context.Context, _ access.Subject, params any) (access.Resource, error) {
	var name string
	switch p := params.(type) {
	case *api.ApproveRunAsParams:
		name = p.Name
	case *api.ApproveSandboxParams:
		name = p.Name
	case *api.NameParams:
		name = p.Name
	}
	return m.Catalog.Resource(ctx, name)
}

// load returns the record (bound to the policy decision's revision) and
// its approvals.
func (m *Module) load(c *module.Call, name string) (svc.Record, svc.Approvals, error) {
	if err := validate.ServiceName(name); err != nil {
		return svc.Record{}, nil, err
	}
	rec, err := m.Catalog.Record(c.Ctx, name)
	if errors.Is(err, fault.NotFound) {
		return rec, nil, fault.New(fault.NotFound, "service %s is not registered", name)
	}
	if err != nil {
		return rec, nil, err
	}
	// The dispatcher serializes journaled operations, so the record cannot
	// move between this check and the commit.
	if err := module.Stale(c.Grant, rec.Revision); err != nil {
		return rec, nil, err
	}
	apps, err := m.Approvals.Approvals(c.Ctx, name)
	return rec, apps, err
}

func reason(r string) error {
	if err := validate.Text(r, "reason", 300); err != nil || strings.TrimSpace(r) == "" {
		return fault.New(fault.Invalid, "a reason is required")
	}
	return nil
}

// write runs an approval-table change as a journaled operation.
func (m *Module) write(c *module.Call, op api.Op, subject string, plan any, fn func(Repo) error) (string, error) {
	o, err := m.Journal.Begin(c.Ctx, string(op), subject, c.Subject.UID, plan, nil)
	if err != nil {
		return "", err
	}
	c.OpID = o.ID()
	if err := m.Journal.Commit(c.Ctx, o, fn); err != nil {
		return "", o.Abort(c.Ctx, err)
	}
	return o.ID(), nil
}

// approveRunAs binds a run-as approval to the current contract. The admin
// names the identity being approved; it must be the contract's.
func (m *Module) approveRunAs(c *module.Call) (any, error) {
	p := c.Params.(*api.ApproveRunAsParams)
	if err := reason(p.Reason); err != nil {
		return nil, err
	}
	rec, _, err := m.load(c, p.Name)
	if err != nil {
		return nil, err
	}
	s := rec.Spec
	if rec.Origin != svc.OriginManaged {
		return nil, fault.New(fault.Conflict, "run-as exceptions apply to managed services only")
	}
	if s.Run.User != p.User || s.Run.Group != p.Group {
		return nil, fault.New(fault.Conflict, "service %s runs as %s:%s; update its contract before approving %s:%s", p.Name, s.Run.User, s.Run.Group, p.User, p.Group)
	}
	if s.Run.User == m.Env.OpsUser && s.Run.Group == m.Env.OpsGroup {
		return nil, fault.New(fault.Invalid, "service %s runs as the ops identity; there is nothing to approve", p.Name)
	}
	if err := account.CheckRunAs(m.Directory, p.User, p.Group); err != nil {
		return nil, err
	}
	now := m.Env.Now().Unix()
	id, err := m.write(c, api.OpServiceRunAsApprove, p.Name, p, func(tx Repo) error {
		return tx.PutApproval(svc.Approval{Service: p.Name, Kind: svc.ApprovalRunAs, SpecDigest: svc.Digest(s),
			Reason: p.Reason, ApprovedByUID: c.Subject.UID, ApprovedBy: c.Subject.User, CreatedAt: now})
	})
	if err != nil {
		return nil, err
	}
	m.Env.Events.Publish(c.Ctx, api.EventServiceRunAsApproved, p.Name, p.User+":"+p.Group)
	return api.OpResult{OpID: id, Message: "run-as " + p.User + ":" + p.Group + " approved for " + p.Name + " (bound to the current contract)"}, nil
}

// approveSandbox approves the relaxed hardening of the current contract.
func (m *Module) approveSandbox(c *module.Call) (any, error) {
	p := c.Params.(*api.ApproveSandboxParams)
	if err := reason(p.Reason); err != nil {
		return nil, err
	}
	rec, _, err := m.load(c, p.Name)
	if err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged {
		return nil, fault.New(fault.Conflict, "sandbox exceptions apply to managed services only")
	}
	if rec.Spec.Unit.Hardening != svc.HardeningRelaxed {
		return nil, fault.New(fault.Invalid, "service %s has strict hardening; there is nothing to approve", p.Name)
	}
	now := m.Env.Now().Unix()
	id, err := m.write(c, api.OpServiceSandboxApprove, p.Name, p, func(tx Repo) error {
		return tx.PutApproval(svc.Approval{Service: p.Name, Kind: svc.ApprovalSandbox, SpecDigest: svc.Digest(rec.Spec),
			Reason: p.Reason, ApprovedByUID: c.Subject.UID, ApprovedBy: c.Subject.User, CreatedAt: now})
	})
	if err != nil {
		return nil, err
	}
	m.Env.Events.Publish(c.Ctx, api.EventServiceSandboxApproved, p.Name, "")
	return api.OpResult{OpID: id, Message: "relaxed hardening approved for " + p.Name + " (bound to the current contract)"}, nil
}

// revoke deletes an approval. An installed service would keep running
// with the revoked exception, so it must be uninstalled first.
func (m *Module) revoke(kind string) module.Handler {
	op, revoked := api.OpServiceRunAsRevoke, event.Kind(api.EventServiceRunAsRevoked)
	if kind == svc.ApprovalSandbox {
		op, revoked = api.OpServiceSandboxRevoke, api.EventServiceSandboxRevoked
	}
	return func(c *module.Call) (any, error) {
		name := c.Params.(*api.NameParams).Name
		rec, apps, err := m.load(c, name)
		if err != nil {
			return nil, err
		}
		if _, ok := apps[kind]; !ok {
			return nil, fault.New(fault.NotFound, "service %s has no %s approval", name, kind)
		}
		if rec.Installed {
			return nil, fault.New(fault.Conflict, "service %s is installed; uninstall it before revoking", name)
		}
		id, err := m.write(c, op, name, map[string]string{"kind": kind}, func(tx Repo) error {
			return tx.DeleteApproval(name, kind)
		})
		if err != nil {
			return nil, err
		}
		m.Env.Events.Publish(c.Ctx, revoked, name, "")
		return api.OpResult{OpID: id, Message: kind + " approval revoked for " + name}, nil
	}
}

// Forget deletes every approval of a service as part of the caller's
// commit (service.delete), so a later service of the same name never
// inherits them.
func (m *Module) Forget(name string) journal.Change {
	return m.Journal.Change(func(tx Repo) error {
		for _, k := range svc.ApprovalKinds {
			if err := tx.DeleteApproval(name, k); err != nil && !errors.Is(err, fault.NotFound) {
				return err
			}
		}
		return nil
	})
}

// Reader is the read side of the approval table.
type Reader struct {
	Store port.Reader[Repo]
}

// Approvals returns the approvals of one service.
func (r *Reader) Approvals(ctx context.Context, name string) (svc.Approvals, error) {
	all, err := r.ForServices(ctx, []string{name})
	return all[name], err
}

// ForServices returns the approvals of each named service (an empty set
// for a service without any).
func (r *Reader) ForServices(ctx context.Context, names []string) (map[string]svc.Approvals, error) {
	out := make(map[string]svc.Approvals, len(names))
	err := r.Store.Read(ctx, func(tx Repo) error {
		for _, n := range names {
			apps := svc.Approvals{}
			for _, k := range svc.ApprovalKinds {
				a, err := tx.GetApproval(n, k)
				if err == nil {
					apps[k] = a
				} else if !errors.Is(err, fault.NotFound) {
					return err
				}
			}
			out[n] = apps
		}
		return nil
	})
	return out, err
}
