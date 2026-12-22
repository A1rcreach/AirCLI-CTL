package policy

import (
	"slices"
	"testing"
)

func TestExplainReasons(t *testing.T) {
	svc := WithAttrs(Service, "web", map[string]string{"kind": Service, "name": "web", "home": "plain", "plain": "true"})
	bob := Subject{User: "bob", Roles: []string{"ops"}}
	vs := []Version{{Role: "ops", Version: 4, Rules: []Rule{
		{Effect: EffectAllow, Ops: []string{"host_user.list"}},
		{Effect: EffectAllow, Ops: []string{"service.restart"}, When: []Cond{EqStr("resource.name", "api")}},
		{Effect: EffectAllow, Ops: []string{"service.start"}},
		{Effect: EffectDeny, Ops: []string{"service.start"}},
	}}}
	cases := []struct {
		code string
		r    Request
	}{
		{ReasonUnknownOp, Request{Subject: bob, Op: "x.y", Meta: OpMeta{}}},
		{ReasonInternalOnly, Request{Subject: bob, Op: "plan.apply", Meta: OpMeta{Mode: ModeInternal}}},
		{ReasonAnonymous, Request{Op: "identity.login", Meta: OpMeta{Mode: ModeAnonymous}}},
		{ReasonNoAccount, Request{Op: "host_user.list", Meta: OpMeta{Mode: ModeAuthorized, ExplicitOnly: true}}},
		{ReasonSelf, Request{Subject: bob, Op: "identity.whoami", Meta: OpMeta{Mode: ModeSelf}}},
		{ReasonAdmin, Request{Subject: Subject{User: "root", Root: true}, Op: "access.show", Meta: OpMeta{Mode: ModeAuthorized}}},
		{ReasonOwner, Request{Subject: bob, Op: "notify.read", Meta: OpMeta{Mode: ModeAuthorized, OwnerRelation: true}, Resource: OwnedResource(Notification, "bob", "bob")}},
		{ReasonNotOwner, Request{Subject: bob, Op: "notify.read", Meta: OpMeta{Mode: ModeAuthorized, OwnerRelation: true}, Resource: OwnedResource(Notification, "carol", "carol")}},
		{ReasonNoRole, Request{Subject: Subject{User: "nora"}, Op: "host_user.list", Meta: OpMeta{Mode: ModeAuthorized, ExplicitOnly: true}}},
		{ReasonRole, Request{Subject: bob, Op: "host_user.list", Meta: OpMeta{Mode: ModeAuthorized, ExplicitOnly: true}}},
		{ReasonOutOfScope, Request{Subject: bob, Op: "group.list", Meta: OpMeta{Mode: ModeAuthorized, ExplicitOnly: true}}},
		{ReasonNoRule, Request{Subject: bob, Op: "access.show", Meta: OpMeta{Mode: ModeAuthorized}}},
		{ReasonOutOfScope, Request{Subject: bob, Op: "service.restart", Meta: OpMeta{Mode: ModeAuthorized}}},
		{ReasonOutOfScope, Request{Subject: bob, Op: "service.restart", Meta: OpMeta{Mode: ModeAuthorized}, Resource: svc}},
		{ReasonNoRule, Request{Subject: bob, Op: "service.stop", Meta: OpMeta{Mode: ModeAuthorized}, Resource: svc}},
		{ReasonDenied, Request{Subject: bob, Op: "service.start", Meta: OpMeta{Mode: ModeAuthorized}, Resource: svc}},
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
	}
	for _, w := range ReasonCodes {
		if !seen[w] && w != ReasonAccountDisabled && w != ReasonAccountDeleted && w != ReasonAuthzUnavailable && w != ReasonAutoRenew && w != ReasonAutoCorrect && w != ReasonAutoDiscover && w != ReasonSecretRotated && w != ReasonInternalOp && w != ReasonAdminRequired {
			t.Errorf("reason %s never given", w)
		}
	}
}
