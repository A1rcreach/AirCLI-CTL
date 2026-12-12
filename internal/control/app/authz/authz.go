// Package authz is the control plane's authorizer (L4.1): it evaluates
// the policy (control/domain/policy) against the versions in effect of
// the roles the caller holds (their union). Every account request is
// decided here, once.
package authz

import (
	"context"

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

// Explain decides one request and returns the rule trace. The versions
// in effect of the caller's roles are read in one transaction, only when
// the class is decided by role rules.
func (p *Policy) Explain(ctx context.Context, c module.Caller, op api.Op, class policy.Class, res policy.Resource) (policy.Decision, []string, error) {
	s := c.Subject()
	var versions []policy.Version
	if class.Delegable() && !s.Admin() && len(s.Roles) > 0 {
		if err := p.Store.Read(ctx, func(r port.PolicyRepo) error {
			var err error
			versions, err = r.Current(s.Roles)
			return err
		}); err != nil {
			return policy.Decision{Rule: "default-deny", Reason: "role versions unreadable"}, []string{"role versions unreadable: " + err.Error()}, nil
		}
	}
	d, trace := policy.Evaluate(policy.Request{Subject: s, Op: string(op), Class: class, Resource: res}, versions)
	return d, trace, nil
}
