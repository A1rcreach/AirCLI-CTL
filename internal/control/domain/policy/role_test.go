package policy

import (
	"slices"
	"testing"
)

func TestManagedTemplateDigestStable(t *testing.T) {
	if d := Digest(MemberTemplate()); d == "" {
		t.Fatal("empty member template digest")
	}
	for _, r := range MemberTemplate() {
		for _, op := range r.Ops {
			if m, ok := testMetas[op]; ok && !m.ExplicitOnly {
				t.Errorf("template op %s is not explicit-only: %+v", op, m)
			}
		}
	}
}

func TestCanonicalDigest(t *testing.T) {
	a := []Rule{
		{Effect: EffectAllow, Ops: []string{"service.stop", "service.start", "service.stop"}, When: []Cond{InStr("resource.name", "b", "a")}},
		{Effect: EffectAllow, Ops: []string{"host_user.show"}},
	}
	b := []Rule{
		{Effect: EffectAllow, Ops: []string{"host_user.show"}},
		{Effect: EffectAllow, Ops: []string{"service.start", "service.stop"}, When: []Cond{InStr("resource.name", "a", "b")}},
		{Effect: EffectAllow, Ops: []string{"host_user.show"}},
	}
	if Digest(a) != Digest(b) {
		t.Errorf("equal rules, different digests: %v %v", Canonical(a), Canonical(b))
	}
	if c := Canonical(a); len(c) != 2 || !slices.Equal(c[1].Ops, []string{"service.start", "service.stop"}) {
		t.Errorf("canonical %+v", c)
	}
	if Digest(a) == Digest(append(b, Rule{Effect: EffectAllow, Ops: []string{"service.delete"}})) {
		t.Error("different rules, equal digests")
	}
}

func TestExplicitOnlyNeedsListing(t *testing.T) {
	s := Subject{User: "ops", Roles: []string{"svc"}}
	vs := []Version{{Role: "svc", Version: 3, Rules: []Rule{{Effect: EffectAllow, Ops: []string{"service.*"}}}}}
	meta := OpMeta{Mode: ModeAuthorized, ExplicitOnly: true}
	if d, _ := Evaluate(Request{Subject: s, Op: "service.list", Meta: meta}, RoleGrants(vs)); d.Allow {
		t.Errorf("wildcard covered an explicit-only op: %+v", d)
	}
	vs[0].Rules = append(vs[0].Rules, Rule{Effect: EffectAllow, Ops: []string{"service.list"}})
	if d, _ := Evaluate(Request{Subject: s, Op: "service.list", Meta: meta}, RoleGrants(vs)); !d.Allow || d.Rule != "role/svc@3" {
		t.Errorf("listed explicit-only op denied: %+v", d)
	}
}
