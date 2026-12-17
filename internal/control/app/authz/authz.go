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
	versions []policy.Version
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
// transaction: the revision, the account and its roles as stored (the
// caller was resolved in an earlier transaction; root, which is no
// stored account, keeps its built-in admin role) and the versions in
// effect of those roles.
func (p *Policy) Snapshot(ctx context.Context, c module.Caller) Snapshot {
	if in := c.Internal(); in != "" {
		return Snapshot{internal: in}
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
	return Snapshot{subject: s, versions: versions, revision: rev}
}

// Decide decides one request on the snapshot and returns the rule trace.
func (s Snapshot) Decide(op api.Op, class policy.Class, res policy.Resource) (policy.Decision, []policy.Step) {
	if s.internal != "" {
		return internal(s.internal, op)
	}
	if s.refused != nil {
		return *s.refused, s.trace
	}
	d, trace := policy.Evaluate(policy.Request{Subject: s.subject, Op: string(op), Class: class, Resource: res}, s.versions)
	d.Revision, d.Roles = s.revision, []string{}
	for _, v := range s.versions {
		d.Roles = append(d.Roles, v.Label())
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
