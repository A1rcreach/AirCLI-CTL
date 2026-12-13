package policy

import (
	"slices"
	"strings"
	"testing"
)

// TestExplainReasons: every reason Evaluate can give is one of the fixed
// words, each is reachable, and the trace names every held rule that did
// not apply.
func TestExplainReasons(t *testing.T) {
	web := &Facts{Name: "web", Kind: "plain", Plain: true}
	svc := Resource{Kind: Service, Name: "web", Service: web}
	bob := Subject{User: "bob", Roles: []string{"ops"}}
	vs := []Version{{Role: "ops", Version: 4, Rules: []Rule{
		{Ops: []string{"user.list"}},
		{Ops: []string{"service.restart"}, Selector: ServiceSelector{Names: []string{"api"}}},
		{Ops: []string{"service.start"}},
	}}}
	cases := []struct {
		code string
		r    Request
	}{
		{ReasonUnknownOp, Request{Subject: bob, Op: "x.y", Class: Class(99)}},
		{ReasonClassLinkOnly, Request{Subject: bob, Op: "plan.apply", Class: LinkOnly}},
		{ReasonEntry, Request{Op: "identity.login", Class: Entry}},
		{ReasonNoAccount, Request{Op: "user.list", Class: PublicRead}},
		{ReasonSelf, Request{Subject: bob, Op: "identity.whoami", Class: Self}},
		{ReasonAdmin, Request{Subject: Subject{User: "alice", Roles: []string{RoleAdmin}}, Op: "policy.show", Class: AdminOnly}},
		{ReasonOwner, Request{Subject: bob, Op: "notify.read", Class: SelfOrAdmin, Resource: Resource{Owner: "bob"}}},
		{ReasonNotOwner, Request{Subject: bob, Op: "notify.read", Class: SelfOrAdmin, Resource: Resource{Owner: "carol"}}},
		{ReasonNoRole, Request{Subject: Subject{User: "nora"}, Op: "user.list", Class: PublicRead}},
		{ReasonRole, Request{Subject: bob, Op: "user.list", Class: PublicRead}},
		{ReasonNotListed, Request{Subject: bob, Op: "group.list", Class: PublicRead}},
		{ReasonClassAdminOnly, Request{Subject: bob, Op: "policy.show", Class: AdminOnly}},
		{ReasonNoFacts, Request{Subject: bob, Op: "service.start", Class: ServiceOp}},
		{ReasonSelectorMismatch, Request{Subject: bob, Op: "service.restart", Class: ServiceOp, Resource: svc}},
		{ReasonNoRule, Request{Subject: bob, Op: "service.stop", Class: ServiceOp, Resource: svc}},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		d, trace := Evaluate(c.r, vs)
		if d.ReasonCode != c.code || !slices.Contains(ReasonCodes, d.ReasonCode) {
			t.Errorf("%s: reason %q (%s), want %q", c.r.Op, d.ReasonCode, d.Reason, c.code)
		}
		seen[c.code] = true
		if c.code == ReasonNoRule {
			for _, want := range []string{"rule 1 does not apply", "rule 2 does not apply", "rule 3 does not apply"} {
				if !slices.ContainsFunc(trace, func(s string) bool { return strings.Contains(s, "role:ops@4 "+want) }) {
					t.Errorf("trace %q lacks %q", trace, want)
				}
			}
		}
		if c.code == ReasonNotListed && !slices.ContainsFunc(trace, func(s string) bool { return strings.Contains(s, "rule 1 does not apply") }) {
			t.Errorf("public read trace %q lacks the rule that does not list it", trace)
		}
	}
	// the account words come from the authorizer's snapshot (authz), the
	// internal principal's words from the authorizer too
	for _, w := range ReasonCodes {
		if !seen[w] && w != ReasonAccountDisabled && w != ReasonAccountGone && w != ReasonUnreadable && w != ReasonAutoRenew && w != ReasonAutoCorrect && w != ReasonSecretRotated && w != ReasonInternalOp {
			t.Errorf("reason %s never given", w)
		}
	}
}
