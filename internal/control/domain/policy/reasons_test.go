package policy

import (
	"slices"
	"testing"
)

// TestExplainReasons: every reason Evaluate can give is one of the fixed
// words, each is reachable, and the trace names every held rule that did
// not apply.
func TestExplainReasons(t *testing.T) {
	web := &Facts{Name: "web", Home: "plain", Plain: true}
	svc := Resource{Kind: Service, Name: "web", Service: web}
	bob := Subject{User: "bob", Roles: []string{"ops"}}
	vs := []Version{{Role: "ops", Version: 4, Rules: []Rule{
		{Effect: EffectAllow, Ops: []string{"host_user.list"}},
		{Effect: EffectAllow, Ops: []string{"service.restart"}, Selector: Selector{Attrs: map[string][]string{"name": {"api"}}}},
		{Effect: EffectAllow, Ops: []string{"service.start"}},
		{Effect: EffectDeny, Ops: []string{"service.start"}},
	}}}
	cases := []struct {
		code string
		r    Request
	}{
		{ReasonUnknownOp, Request{Subject: bob, Op: "x.y", Class: Class(99)}},
		{ReasonInternalOnly, Request{Subject: bob, Op: "plan.apply", Class: Internal}},
		{ReasonAnonymous, Request{Op: "identity.login", Class: Anonymous}},
		{ReasonNoAccount, Request{Op: "host_user.list", Class: RoleRead}},
		{ReasonSelf, Request{Subject: bob, Op: "identity.whoami", Class: Self}},
		{ReasonAdmin, Request{Subject: Subject{User: "alice", Roles: []string{RoleAdmin}}, Op: "access.show", Class: AdminOnly}},
		{ReasonOwner, Request{Subject: bob, Op: "notify.read", Class: OwnerOrAdmin, Resource: Resource{Owner: "bob"}}},
		{ReasonNotOwner, Request{Subject: bob, Op: "notify.read", Class: OwnerOrAdmin, Resource: Resource{Owner: "carol"}}},
		{ReasonNoRole, Request{Subject: Subject{User: "nora"}, Op: "host_user.list", Class: RoleRead}},
		{ReasonRole, Request{Subject: bob, Op: "host_user.list", Class: RoleRead}},
		{ReasonOutOfScope, Request{Subject: bob, Op: "group.list", Class: RoleRead}},
		{ReasonAdminRequired, Request{Subject: bob, Op: "access.show", Class: AdminOnly}},
		{ReasonServiceInfoUnavailable, Request{Subject: bob, Op: "service.start", Class: ServiceOp}},
		{ReasonOutOfScope, Request{Subject: bob, Op: "service.restart", Class: ServiceOp, Resource: svc}},
		{ReasonNoRule, Request{Subject: bob, Op: "service.stop", Class: ServiceOp, Resource: svc}},
		{ReasonDenied, Request{Subject: bob, Op: "service.start", Class: ServiceOp, Resource: svc}},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		d, trace := Evaluate(c.r, RoleGrants(vs))
		if d.ReasonCode != c.code || !slices.Contains(ReasonCodes, d.ReasonCode) {
			t.Errorf("%s: reason %q (%s), want %q", c.r.Op, d.ReasonCode, d.Detail, c.code)
		}
		seen[c.code] = true
		if c.code == ReasonNoRule {
			for _, want := range []string{"1", "2", "3"} {
				if !slices.ContainsFunc(trace, func(s Step) bool {
					return s.Key == "trace.rule_not_covering" && s.Args["version"] == "role/ops@4" && s.Args["rule"] == want
				}) {
					t.Errorf("trace %v lacks rule %s", trace, want)
				}
			}
		}
		if c.code == ReasonOutOfScope && !slices.ContainsFunc(trace, func(s Step) bool { return s.Args["rule"] == "1" && s.Key != "trace.rule_matches" }) {
			t.Errorf("public read trace %q lacks the rule that does not list it", trace)
		}
	}
	// the account words come from the authorizer's snapshot (authz), the
	// internal principal's words from the authorizer too
	for _, w := range ReasonCodes {
		if !seen[w] && w != ReasonAccountDisabled && w != ReasonAccountDeleted && w != ReasonAuthzUnavailable && w != ReasonAutoRenew && w != ReasonAutoCorrect && w != ReasonAutoDiscover && w != ReasonSecretRotated && w != ReasonInternalOp {
			t.Errorf("reason %s never given", w)
		}
	}
}
