package service

import (
	"fmt"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	svc "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
	"github.com/A1rcreach/AirCLI-CTL/internal/validate"
)

// Grants are business data only: they bind an exception to the
// current contract (its digest) and change nothing on the machine, so
// they are committed in ctl.db without a plan. Install checks them; the
// host agent's floor checks the machine side (run identity, sealed program).

func reason(r string) error {
	if err := validate.Text(r, "reason", 300); err != nil || strings.TrimSpace(r) == "" {
		return fault.User(fault.Invalid, "err.detail.service.reason_required", nil, "a reason is required")
	}
	return nil
}

// grant stores an grant of the record's current contract.
func (m *Module) grant(c *module.Call, rec svc.Record, kind, reason string, ev event) error {
	a := svc.Grant{Service: rec.Name(), Kind: kind, SpecDigest: svc.Digest(rec.Spec), Reason: reason,
		GrantedBy: c.Caller.User, CreatedAt: m.Env.Clock.Now().Unix()}
	if err := m.Store.Write(c.Ctx, func(tx Repo) error {
		cur, err := tx.GetService(rec.Name())
		if err != nil {
			return err
		}
		if cur.Revision != rec.Revision {
			return fault.User(fault.Conflict, "err.detail.service.service_changed_granted", map[string]string{"service": fmt.Sprint(rec.Name())}, "service %s changed while it was being granted", rec.Name())
		}
		if err := tx.PutGrant(a); err != nil {
			return err
		}
		return m.Events.Append(tx, ev.kind, ev.subject, ev.data)
	}); err != nil {
		return err
	}
	m.Events.Published(ev.kind)
	return nil
}

// grantRunAs binds a run-as grant to the current contract. The admin
// names the identity being granted; it must be the contract's.
func (m *Module) grantRunAs(c module.TypedCall[api.GrantRunAsParams]) (any, error) {
	p := c.Params
	if err := reason(p.Reason); err != nil {
		return nil, err
	}
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := stale(c.Call, rec); err != nil {
		return nil, err
	}
	s := rec.Spec
	if rec.Origin != svc.OriginManaged || s.Runtime.Systemd == nil {
		return nil, fault.User(fault.Conflict, "err.detail.service.run_exceptions_apply_managed_systemd_services", nil, "run-as exceptions apply to managed systemd services only")
	}
	if s.Runtime.Systemd.Run.User != p.User || s.Runtime.Systemd.Run.Group != p.Group {
		return nil, fault.User(fault.Conflict, "err.detail.service.service_runs_update_contract_granting", map[string]string{"service": fmt.Sprint(p.Name), "value": fmt.Sprint(s.Runtime.Systemd.Run.User), "other": fmt.Sprint(s.Runtime.Systemd.Run.Group), "granting": fmt.Sprint(p.User), "more": fmt.Sprint(p.Group)}, "service %s runs as %s:%s; update its contract before granting %s:%s", p.Name, s.Runtime.Systemd.Run.User, s.Runtime.Systemd.Run.Group, p.User, p.Group)
	}
	ops, err := m.ops(c.Ctx)
	if err != nil {
		return nil, err
	}
	if s.Runtime.Systemd.Run.User == ops.User && s.Runtime.Systemd.Run.Group == ops.Group {
		return nil, fault.User(fault.Invalid, "err.detail.service.service_runs_ops_identity_there_nothing", map[string]string{"service": fmt.Sprint(p.Name)}, "service %s runs as the ops identity; there is nothing to grant", p.Name)
	}
	if err := m.grant(c.Call, rec, svc.GrantRunAs, p.Reason, event{api.EventServiceRunAsGranted, p.Name, p.User + ":" + p.Group}); err != nil {
		return nil, err
	}
	return api.OpResult{OpID: c.RequestID, Text: api.Result("result.service.runas_granted", "user", p.User, "group", p.Group, "name", p.Name)}, nil
}

// grantSandbox approves the relaxed hardening of the current contract.
func (m *Module) grantSandbox(c module.TypedCall[api.GrantSandboxParams]) (any, error) {
	p := c.Params
	if err := reason(p.Reason); err != nil {
		return nil, err
	}
	rec, _, err := m.load(c.Ctx, p.Name)
	if err != nil {
		return nil, err
	}
	if err := stale(c.Call, rec); err != nil {
		return nil, err
	}
	if rec.Origin != svc.OriginManaged || rec.Spec.Runtime.Systemd == nil {
		return nil, fault.User(fault.Conflict, "err.detail.service.sandbox_exceptions_apply_to_managed_syst", nil, "sandbox exceptions apply to managed systemd services only")
	}
	if rec.Spec.Runtime.Systemd.Unit.Hardening != svc.HardeningRelaxed {
		return nil, fault.User(fault.Invalid, "err.detail.service.service_strict_hardening_there_nothing_grant", map[string]string{"service": fmt.Sprint(p.Name)}, "service %s has strict hardening; there is nothing to grant", p.Name)
	}
	if err := m.grant(c.Call, rec, svc.GrantSandbox, p.Reason, event{api.EventServiceSandboxGranted, p.Name, ""}); err != nil {
		return nil, err
	}
	return api.OpResult{OpID: c.RequestID, Text: api.Result("result.service.sandbox_granted", "name", p.Name)}, nil
}

// revoke deletes an grant. An installed service would keep running
// with the revoked exception, so it must be uninstalled first.
func (m *Module) revoke(kind string) func(module.TypedCall[api.NameParams]) (any, error) {
	revoked := api.EventServiceRunAsRevoked
	if kind == svc.GrantSandbox {
		revoked = api.EventServiceSandboxRevoked
	}
	return func(c module.TypedCall[api.NameParams]) (any, error) {
		name := c.Params.Name
		rec, apps, err := m.load(c.Ctx, name)
		if err != nil {
			return nil, err
		}
		if err := stale(c.Call, rec); err != nil {
			return nil, err
		}
		if _, ok := apps[kind]; !ok {
			return nil, fault.User(fault.NotFound, "err.detail.service.has_no_grant", map[string]string{"service": fmt.Sprint(name), "value": fmt.Sprint(kind)}, "service %s has no %s grant", name, kind)
		}
		if rec.Installed {
			return nil, fault.User(fault.Conflict, "err.detail.service.is_installed_uninstall_it_before", map[string]string{"service": fmt.Sprint(name)}, "service %s is installed; uninstall it before revoking", name)
		}
		if err := m.Store.Write(c.Ctx, func(tx Repo) error {
			if err := tx.DeleteGrant(name, kind); err != nil {
				return err
			}
			return m.Events.Append(tx, revoked, name, "")
		}); err != nil {
			return nil, err
		}
		m.Events.Published(revoked)
		return api.OpResult{OpID: c.RequestID, Text: api.Result("result.service.grant_revoked", "kind", kind, "name", name)}, nil
	}
}
