// Package policy is the single authorization point (L4.1). It answers,
// exactly once per request, whether a subject may perform an operation on
// a resource, by which rule, and with what visibility. It reads the admin
// lists and group grants through port.PolicyRepo and never writes. The
// class of an operation comes with the request (from the module's op
// table). Only app/dispatch evaluates.
package policy

import (
	"context"
	"fmt"
	"strings"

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

// Policy evaluates requests against the built-in classes and the group
// grants read from one repository (one transaction).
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

	pol, err := p.repo.GetPolicy()
	if err != nil {
		step("policy unreadable: %v", err)
		return deny("default-deny", "policy unreadable"), trace
	}
	if isAdmin(r.Subject, pol) {
		step("admin (uid 0, admin user or admin group member)")
		return access.Decision{Allow: true, Rule: "builtin:admin", Reason: "admin", Scope: access.ScopeFull}, trace
	}
	step("not admin")

	own := r.Resource.Owner != "" && r.Resource.Owner == r.Subject.User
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

// grants matches the group grants for a service operation: every service
// involved (existing, proposed, or each planned one) must be selected.
func (p *Policy) grants(r access.Request, step func(string, ...any), trace []string) (access.Decision, []string) {
	facts := targets(r.Resource)
	if len(facts) == 0 {
		return deny("default-deny", "requires admin (no service facts to match a grant against)"), trace
	}
	all, err := p.repo.ListGrants()
	if err != nil {
		step("grants unreadable: %v", err)
		return deny("default-deny", "grants unreadable"), trace
	}
	reason := "no grant for group(s) " + strings.Join(r.Subject.Groups, ",")
	for _, g := range all {
		if !r.Subject.MemberOf([]string{g.Group}) || !g.CoversOp(r.Op) {
			continue
		}
		ok, why := true, ""
		for _, f := range facts {
			if ok, why = g.Selector.Selects(f); !ok {
				break
			}
		}
		if !ok {
			step("grant %d (group %s) does not apply: %s", g.ID, g.Group, why)
			reason = why
			continue
		}
		step("grant %d (group %s) matches", g.ID, g.Group)
		return access.Decision{Allow: true, Rule: fmt.Sprintf("grant:%d", g.ID), Reason: "granted to group " + g.Group, Scope: access.ScopeOwn}, trace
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

// isAdmin: uid 0, a listed user, or a member of a listed group.
func isAdmin(s access.Subject, pol port.Policy) bool {
	if s.UID == 0 {
		return true
	}
	for _, u := range pol.AdminUsers {
		if u == s.User {
			return true
		}
	}
	return s.MemberOf(pol.AdminGroups)
}
