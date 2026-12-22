// Package authz is the control plane's authorizer (L4.1): it evaluates
// the policy (control/domain/policy) against the caller's active grants.
// Every account request is decided here, once, on one snapshot of ctl.db.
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
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
)

// Repo is what a decision reads: the authorization revision, the
// account, its role names, its grants, and the roles' versions in effect.
type Repo interface {
	AuthzRevision() (int64, error)
	Account(user string) (port.Account, error)
	RolesOf(user string) ([]string, error)
	GrantsOf(account string) ([]policy.Grant, error)
	Current(roles []string) ([]policy.Version, error)
}

// Policy is the authorizer over ctl.db.
type Policy struct {
	Store port.UnitOfWork[Repo]
	Clock clock.Clock
}

func (p *Policy) now() int64 {
	if p.Clock != nil {
		return p.Clock.Now().Unix()
	}
	return 0
}

// Authorize decides one request.
func (p *Policy) Authorize(ctx context.Context, c module.Caller, op api.Op, class policy.Class, res policy.Resource) (policy.Decision, error) {
	d, _ := p.Snapshot(ctx, c).Decide(op, class, res)
	return d, nil
}

// Revision is the current authorization revision.
func (p *Policy) Revision(ctx context.Context) (int64, error) {
	var n int64
	err := p.Store.Read(ctx, func(r Repo) (err error) { n, err = r.AuthzRevision(); return })
	return n, err
}

// Snapshot is the authorization data of one caller as one read
// transaction saw it: every decision taken on it (a whole access.check
// batch) is on the same revision.
type Snapshot struct {
	internal string // the internal principal (no account read)
	subject  policy.Subject
	grants   []policy.Grant
	revision int64
	// refused is the decision of every request when the account is gone,
	// disabled or unreadable
	refused *policy.Decision
	trace   []policy.Step
}

// Revision is the authorization revision the snapshot was read at.
func (s Snapshot) Revision() int64 { return s.revision }

// Roles are the roles the account holds as the snapshot read them.
func (s Snapshot) Roles() []string { return append([]string{}, s.subject.Roles...) }

// Snapshot reads everything a decision for c depends on in one read
// transaction: the revision, the account and its grants as stored (the
// caller was resolved in an earlier transaction; root, which is no
// stored account, keeps its built-in admin role). Role grants are
// filled with the role's current version. Expired grants are dropped
// before Evaluate.
func (p *Policy) Snapshot(ctx context.Context, c module.Caller) Snapshot {
	if in := c.Internal(); in != "" {
		return Snapshot{internal: in}
	}
	s := c.Subject()
	var rev int64
	var grants []policy.Grant
	now := p.now()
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
			held, err := r.GrantsOf(s.User)
			if err != nil {
				return err
			}
			var roles []string
			for _, g := range held {
				if g.Source == policy.GrantRole && g.Role != "" {
					roles = append(roles, g.Role)
				}
			}
			versions, err := r.Current(roles)
			if err != nil {
				return err
			}
			byRole := map[string]policy.Version{}
			for _, v := range versions {
				byRole[v.Role] = v
			}
			for _, g := range held {
				if !g.Active(now) {
					continue
				}
				if g.Source == policy.GrantRole {
					if v, ok := byRole[g.Role]; ok {
						g.Rules, g.Version = v.Rules, v.Label()
					}
				}
				grants = append(grants, g)
			}
		}
		return nil
	})
	switch {
	case errors.Is(err, errDisabled), errors.Is(err, errGone):
		why, code, step := "account "+s.User+" "+err.Error(), policy.ReasonAccountDisabled, "trace.account_disabled"
		if errors.Is(err, errGone) {
			code, step = policy.ReasonAccountDeleted, "trace.account_deleted"
		}
		return Snapshot{revision: rev, refused: &policy.Decision{Rule: "builtin/deny", Detail: why, ReasonCode: code, Revision: rev},
			trace: []policy.Step{policy.NewStep(step, "account", s.User)}}
	case err != nil:
		return Snapshot{refused: &policy.Decision{Rule: "builtin/deny", Detail: "authorization data unreadable", ReasonCode: policy.ReasonAuthzUnavailable},
			trace: []policy.Step{policy.NewStep("trace.authz_unavailable")}}
	}
	return Snapshot{subject: s, grants: grants, revision: rev}
}

// Decide decides one request on the snapshot and returns the rule trace.
func (s Snapshot) Decide(op api.Op, class policy.Class, res policy.Resource) (policy.Decision, []policy.Step) {
	if s.internal != "" {
		return internal(s.internal, op)
	}
	if s.refused != nil {
		return *s.refused, s.trace
	}
	d, trace := policy.Evaluate(policy.Request{Subject: s.subject, Op: string(op), Class: class, Resource: res}, s.grants)
	d.Revision, d.Roles = s.revision, []string{}
	for _, g := range s.grants {
		d.Roles = append(d.Roles, g.Label())
	}
	return d, trace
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
	module.DiscoveryPrincipal: {api.OpServiceDiscoverySync, policy.ReasonAutoDiscover},
}

// internal decides a request of an internal principal: its own operation
// is allowed, everything else denied; no account or role is read.
func internal(principal string, op api.Op) (policy.Decision, []policy.Step) {
	if a, ok := internalOps[principal]; ok && a.op == op {
		why := principal + " runs " + string(op)
		return policy.Decision{Allow: true, Rule: "internal/" + principal, Detail: why, ReasonCode: a.code, Roles: []string{}}, []policy.Step{policy.NewStep("trace.internal_allowed", "principal", principal, "op", string(op))}
	}
	why := principal + " may not run " + string(op)
	return policy.Decision{Rule: "builtin/deny", Detail: why, ReasonCode: policy.ReasonInternalOp, Roles: []string{}}, []policy.Step{policy.NewStep("trace.internal_refused", "principal", principal, "op", string(op))}
}
