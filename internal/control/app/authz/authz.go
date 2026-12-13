// Package authz is the control plane's authorizer (L4.1): it evaluates
// the policy (control/domain/policy) against the versions in effect of
// the roles the caller holds (their union). Every account request is
// decided here, once, on one snapshot of ctl.db.
package authz

import (
	"context"
	"errors"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/app/module"
	did "github.com/A1rcreach/AirCLI-CTL/internal/control/domain/identity"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/domain/policy"
	"github.com/A1rcreach/AirCLI-CTL/internal/control/port"
	"github.com/A1rcreach/AirCLI-CTL/internal/fault"
)

// Repo is what a decision reads: the authorization revision, the
// account and its roles, and the roles' versions in effect.
type Repo interface {
	AuthzRevision() (int64, error)
	Account(user string) (port.Account, error)
	RolesOf(user string) ([]string, error)
	Current(roles []string) ([]policy.Version, error)
}

// Policy is the authorizer over ctl.db.
type Policy struct {
	Store port.UnitOfWork[Repo]
}

// Authorize decides one request.
func (p *Policy) Authorize(ctx context.Context, c module.Caller, op api.Op, class policy.Class, res policy.Resource) (policy.Decision, error) {
	d, _, err := p.Explain(ctx, c, op, class, res)
	return d, err
}

// Revision is the current authorization revision.
func (p *Policy) Revision(ctx context.Context) (int64, error) {
	var n int64
	err := p.Store.Read(ctx, func(r Repo) (err error) { n, err = r.AuthzRevision(); return })
	return n, err
}

// Explain decides one request and returns the rule trace. Everything the
// decision depends on is read in one read transaction: the revision, the
// account and its roles as stored (the caller was resolved in an earlier
// transaction; root, which is no stored account, keeps its built-in
// admin role) and the versions in effect of those roles.
func (p *Policy) Explain(ctx context.Context, c module.Caller, op api.Op, class policy.Class, res policy.Resource) (policy.Decision, []string, error) {
	if in := c.Internal(); in != "" {
		return internal(in, op)
	}
	s := c.Subject()
	var rev int64
	var versions []policy.Version
	err := p.Store.Read(ctx, func(r Repo) error {
		var err error
		if rev, err = r.AuthzRevision(); err != nil {
			return err
		}
		if s.User != "" && s.User != did.Root {
			a, err := r.Account(s.User)
			switch {
			case errors.Is(err, fault.NotFound):
				return errGone
			case err != nil:
				return err
			case a.Disabled:
				return errDisabled
			}
			if s.Roles, err = r.RolesOf(s.User); err != nil {
				return err
			}
		}
		if len(s.Roles) > 0 {
			// read for every class: the decision records the versions held
			versions, err = r.Current(s.Roles)
		}
		return err
	})
	switch {
	case errors.Is(err, errDisabled), errors.Is(err, errGone):
		why, code := "account "+s.User+" "+err.Error(), policy.ReasonAccountDisabled
		if errors.Is(err, errGone) {
			code = policy.ReasonAccountGone
		}
		return policy.Decision{Rule: "default-deny", Reason: why, ReasonCode: code, Revision: rev}, []string{why}, nil
	case err != nil:
		return policy.Decision{Rule: "default-deny", Reason: "authorization data unreadable", ReasonCode: policy.ReasonUnreadable},
			[]string{"authorization data unreadable: " + err.Error()}, nil
	}
	d, trace := policy.Evaluate(policy.Request{Subject: s, Op: string(op), Class: class, Resource: res}, versions)
	d.Revision, d.Roles = rev, []string{}
	for _, v := range versions {
		d.Roles = append(d.Roles, v.Label())
	}
	return d, trace, nil
}

var (
	errDisabled = errors.New("is disabled")
	errGone     = errors.New("no longer exists")
)

// internalOps is the one operation each internal principal may run.
var internalOps = map[string]struct {
	op   api.Op
	code string
}{
	module.RenewPrincipal:     {api.OpCertRenew, policy.ReasonAutoRenew},
	module.ReconcilePrincipal: {api.OpReconcileCorrect, policy.ReasonAutoCorrect},
	module.RotationPrincipal:  {api.OpServiceRedeliver, policy.ReasonSecretRotated},
}

// internal decides a request of an internal principal: its own operation
// is allowed, everything else denied; no account or role is read.
func internal(principal string, op api.Op) (policy.Decision, []string, error) {
	if a, ok := internalOps[principal]; ok && a.op == op {
		why := principal + " runs " + string(op)
		return policy.Decision{Allow: true, Rule: "internal:" + principal, Reason: why, ReasonCode: a.code, Roles: []string{}}, []string{why}, nil
	}
	why := principal + " may not run " + string(op)
	return policy.Decision{Rule: "default-deny", Reason: why, ReasonCode: policy.ReasonInternalOp, Roles: []string{}}, []string{why}, nil
}
