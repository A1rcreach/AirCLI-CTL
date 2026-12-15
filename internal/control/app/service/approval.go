package service

import (
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Approvals are business data only: they bind an exception to the
// current contract (its digest) and change nothing on the machine, so
// they are committed in ctl.db without a plan. Install checks them; the
// host agent's floor checks the machine side (run identity, sealed program).

func reason(r string) error {
	if err := validate.Text(r, "reason", 300); err != nil || strings.TrimSpace(r) == "" {
		return fault.New(fault.Invalid, "a reason is required")
	}
	return nil
}

// approve stores an approval of the record's current contract.
func (m *Module) approve(c *module.Call, rec svc.Record, kind, reason string, ev event) error {
	a := svc.Approval{Service: rec.Name(), Kind: kind, SpecDigest: svc.Digest(rec.Spec), Reason: reason,
		ApprovedBy: c.Caller.User, CreatedAt: m.Env.Clock.Now().Unix()}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		cur, err := tx.GetService(rec.Name())
		if err != nil {
			return err
		}
		if cur.Revision != rec.Revision {
			return fault.New(fault.Conflict, "service %s changed while it was being approved", rec.Name())
		}
		if err := tx.PutApproval(a); err != nil {
			return err
		}
		return m.Events.Append(tx, ev.kind, ev.subject, ev.data)
	}); err != nil {
		return err
	}
	m.Events.Published(ev.kind)
	return nil
}

// approveRunAs binds a run-as approval to the current contract. The admin
// names the identity being approved; it must be the contract's.
func (m *Module) approveRunAs(c *module.Call) (any, error) {
	p := c.Params.(*api.ApproveRunAsParams)
	if err := reason(p.Reason); err != nil {
		return nil, err
	}
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := stale(c, rec); err != nil {
		return nil, err
	}
	s := rec.Spec
	if rec.Origin != svc.OriginManaged {
		return nil, fault.New(fault.Conflict, "run-as exceptions apply to managed services only")
	}
	if s.Runtime.Systemd.Run.User != p.User || s.Runtime.Systemd.Run.Group != p.Group {
		return nil, fault.New(fault.Conflict, "service %s runs as %s:%s; update its contract before approving %s:%s", p.Name, s.Runtime.Systemd.Run.User, s.Runtime.Systemd.Run.Group, p.User, p.Group)
	}
	ops, _, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	if s.Runtime.Systemd.Run.User == ops.User && s.Runtime.Systemd.Run.Group == ops.Group {
		return nil, fault.New(fault.Invalid, "service %s runs as the ops identity; there is nothing to approve", p.Name)
	}
	if err := m.approve(c, rec, svc.ApprovalRunAs, p.Reason, event{api.EventServiceRunAsGranted, p.Name, p.User + ":" + p.Group}); err != nil {
		return nil, err
	}
	return api.OpResult{OpID: c.RequestID, Message: "run-as " + p.User + ":" + p.Group + " approved for " + p.Name + " (bound to the current contract)"}, nil
}

// approveSandbox approves the relaxed hardening of the current contract.
func (m *Module) approveSandbox(c *module.Call) (any, error) {
	p := c.Params.(*api.ApproveSandboxParams)
	if err := reason(p.Reason); err != nil {
		return nil, err
	}
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := stale(c, rec); err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged {
		return nil, fault.New(fault.Conflict, "sandbox exceptions apply to managed services only")
	}
	if rec.Spec.Runtime.Systemd.Unit.Hardening != svc.HardeningRelaxed {
		return nil, fault.New(fault.Invalid, "service %s has strict hardening; there is nothing to approve", p.Name)
	}
	if err := m.approve(c, rec, svc.ApprovalSandbox, p.Reason, event{api.EventServiceSandboxGranted, p.Name, ""}); err != nil {
		return nil, err
	}
	return api.OpResult{OpID: c.RequestID, Message: "relaxed hardening approved for " + p.Name + " (bound to the current contract)"}, nil
}

// revoke deletes an approval. An installed service would keep running
// with the revoked exception, so it must be uninstalled first.
func (m *Module) revoke(kind string) module.Handler {
	revoked := api.EventServiceRunAsRevoked
	if kind == svc.ApprovalSandbox {
		revoked = api.EventServiceSandboxRevoked
	}
	return func(c *module.Call) (any, error) {
		name := c.Params.(*api.NameParams).Name
		rec, apps, err := m.load(c.Ctx, name)
		if err != nil {
			return nil, err
		}
		if err := stale(c, rec); err != nil {
			return nil, err
		}
		if _, ok := apps[kind]; !ok {
			return nil, fault.New(fault.NotFound, "service %s has no %s approval", name, kind)
		}
		if rec.Installed {
			return nil, fault.New(fault.Conflict, "service %s is installed; uninstall it before revoking", name)
		}
		if err := m.Store.Write(c.Ctx, func(tx Repo) error {
			if err := tx.DeleteApproval(name, kind); err != nil {
				return err
			}
			return m.Events.Append(tx, revoked, name, "")
		}); err != nil {
			return nil, err
		}
		m.Events.Published(revoked)
		return api.OpResult{OpID: c.RequestID, Message: kind + " approval revoked for " + name}, nil
	}
}
