// Package authz is the single authorization point (L4.1). It answers,
// exactly once per request, whether a subject may perform an operation on
// a resource, by which rule, and with what visibility. The subject's role
// comes from app/identity; the permissions of custom roles are read
// through port.PolicyRepo, never written. The
// class of an operation comes with the request (from the module's op
// table). Only app/dispatch evaluates.
package authz

import (
	"context"
	"fmt"

	"github.com/A1rcreach/AirCLI-CTL/internal/domain/access"
	"github.com/A1rcreach/AirCLI-CTL/internal/domain/service"
	"github.com/A1rcreach/AirCLI-CTL/internal/port"
)

// Evaluator is the single authorization point.
type Evaluator interface {
	Evaluate(ctx context.Context, r access.Request) access.Decision
	// Explain is Evaluate plus the rule trace; it backs policy.explain.
	Explain(ctx context.Context, r access.Request) (access.Decision, []string)
}

// Policy evaluates requests against the built-in classes, the built-in
// roles and the permissions of custom roles read from one repository
// (one transaction).
type Policy struct{ repo port.PolicyRepo }

// New returns the evaluator over repo.
func New(repo port.PolicyRepo) *Policy { return &Policy{repo} }

var _ Evaluator = (*Policy)(nil)

// Evaluate decides a request.
func (p *Policy) Evaluate(ctx context.Context, r access.Request) access.Decision {
	d, _ := p.Explain(ctx, r)
	return d
}

func deny(rule, reason string) access.Decision {
	return access.Decision{Allow: false, Rule: rule, Reason: reason}
}

// Explain decides a request and records each step.
func (p *Policy) Explain(_ context.Context, r access.Request) (access.Decision, []string) {
	var trace []string
	step := func(f string, a ...any) { trace = append(trace, fmt.Sprintf(f, a...)) }
	class := r.Class
	if class < access.PublicRead || class > access.InternalOnly {
		step("no built-in class for %s", r.Op)
		return deny("default-deny", "unknown operation"), trace
	}
	step("class %s", class)

	if r.Subject.Internal != "" {
		step("internal subject %s", r.Subject.Internal)
		if class != access.InternalOnly {
			return deny("default-deny", "internal subjects may only perform internal operations"), trace
		}
		if f := r.Resource.Service; f == nil || !f.Plain {
			return deny("default-deny", "automatic correction requires a plain service"), trace
		}
		return access.Decision{Allow: true, Rule: "builtin:internal-auto", Reason: "internal correction of a plain service", Scope: access.ScopeFull}, trace
	}
	if class == access.InternalOnly {
		return deny("default-deny", r.Op+" is internal to the daemon"), trace
	}

	if r.Subject.Role == access.RoleAdmin {
		step("role admin")
		return access.Decision{Allow: true, Rule: "builtin:admin", Reason: "admin", Scope: access.ScopeFull}, trace
	}
	step("role %q is not admin", r.Subject.Role)

	own := owns(r.Subject, r.Resource)
	switch class {
	case access.PublicRead:
		scope := access.ScopePublic
		if own {
			scope = access.ScopeOwn
		}
		return access.Decision{Allow: true, Rule: "builtin:public-read", Reason: "readable by anyone", Scope: scope}, trace
	case access.SelfOrAdmin:
		if own {
			step("resource owner %s is the subject", r.Resource.Owner)
			return access.Decision{Allow: true, Rule: "builtin:self", Reason: "own resource", Scope: access.ScopeOwn}, trace
		}
		return deny("default-deny", "requires admin or the owner"), trace
	case access.AdminOnly:
		return deny("default-deny", "requires admin"), trace
	case access.ServiceOp:
		return p.grants(r, step, trace)
	}
	return deny("default-deny", "no rule"), trace
}

// grants matches the permissions of the subject's role for a service
// operation: every service involved (existing, proposed, or each planned
// one) must be selected.
func (p *Policy) grants(r access.Request, step func(string, ...any), trace []string) (access.Decision, []string) {
	facts := targets(r.Resource)
	if len(facts) == 0 {
		return deny("default-deny", "requires admin (no service facts to match a grant against)"), trace
	}
	if r.Subject.Role == "" || access.BuiltinRole(r.Subject.Role) {
		return deny("default-deny", fmt.Sprintf("role %q holds no permissions", r.Subject.Role)), trace
	}
	all, err := p.repo.ListPermissions()
	if err != nil {
		step("permissions unreadable: %v", err)
		return deny("default-deny", "permissions unreadable"), trace
	}
	reason := "no permission of role " + r.Subject.Role + " covers " + r.Op
	for _, g := range all {
		if g.Role != r.Subject.Role || !g.CoversOp(r.Op) {
			continue
		}
		ok, why := true, ""
		for _, f := range facts {
			if ok, why = g.Selector.Selects(f); !ok {
				break
			}
		}
		if !ok {
			step("permission %d (role %s) does not apply: %s", g.ID, g.Role, why)
			reason = why
			continue
		}
		step("permission %d (role %s) matches", g.ID, g.Role)
		return access.Decision{Allow: true, Rule: fmt.Sprintf("permission:%d", g.ID), Reason: "permitted to role " + g.Role, Scope: access.ScopeOwn}, trace
	}
	return deny("default-deny", reason), trace
}

func targets(res access.Resource) []service.Facts {
	var out []service.Facts
	if res.Service != nil {
		out = append(out, *res.Service)
	}
	if res.Proposed != nil {
		out = append(out, *res.Proposed)
	}
	return append(out, res.Services...)
}

// owns reports whether the subject owns the resource: an account
// resource of its own, or a host resource of the host account bound to it.
func owns(s access.Subject, res access.Resource) bool {
	return res.Owner != "" && res.Owner == s.User || res.HostOwner != "" && res.HostOwner == s.Host
}
