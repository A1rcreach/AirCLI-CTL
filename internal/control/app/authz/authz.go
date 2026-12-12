// Package authz is the control plane's authorizer (L4.1): it evaluates
// the policy (control/domain/policy) against the permissions of the
// custom roles the caller holds (their union). Every account request is decided here, once.
package authz

import (
	"context"
	"slices"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
)

// Policy is the authorizer over the policy repository.
type Policy struct {
	Store port.UnitOfWork[port.PolicyRepo]
}

// Authorize decides one request.
func (p *Policy) Authorize(ctx context.Context, c module.Caller, op api.Op, class policy.Class, res policy.Resource) (policy.Decision, error) {
	d, _, err := p.Explain(ctx, c, op, class, res)
	return d, err
}

// Explain decides one request and returns the rule trace.
func (p *Policy) Explain(ctx context.Context, c module.Caller, op api.Op, class policy.Class, res policy.Resource) (policy.Decision, []string, error) {
	var perms []policy.Permission
	if class == policy.ServiceOp && slices.ContainsFunc(c.Roles, func(r string) bool { return !policy.BuiltinRole(r) }) {
		if err := p.Store.Read(ctx, func(r port.PolicyRepo) error {
			var err error
			perms, err = r.ListPermissions()
			return err
		}); err != nil {
			return policy.Decision{Rule: "default-deny", Reason: "permissions unreadable"}, []string{"permissions unreadable: " + err.Error()}, nil
		}
	}
	d, trace := policy.Evaluate(policy.Request{Subject: c.Subject(), Op: string(op), Class: class, Resource: res}, perms)
	return d, trace, nil
}
