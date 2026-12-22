package policy

import (
	"slices"
	"testing"
)

// memberTemplateDigest pins the managed template of role member: a change of
// the template is a deliberate change of this constant (and, on running
// systems, a notice to the administrators, never a silent new version).
const memberTemplateDigest = "d9d2676de2570d89bf88293a9b3d140a96d15ef737caaaede3a12ceb2e81a9f0"

func TestManagedTemplateDigestStable(t *testing.T) {
	if d := Digest(MemberTemplate()); d != memberTemplateDigest {
		t.Fatalf("managed template of member changed: digest %s", d)
	}
	for _, op := range MemberTemplate()[0].Ops {
		if classes[op] != 0 && classes[op] != RoleRead {
			t.Errorf("template op %s is class %s", op, classes[op])
		}
	}
}

// The canonical form ignores order and duplicates; the digest follows it.
func TestCanonicalDigest(t *testing.T) {
	a := []Rule{{Effect: EffectAllow, Ops: []string{"service.stop", "service.start", "service.stop"}, Selector: Selector{Attrs: map[string][]string{"name": {"b", "a"}}}}, {Effect: EffectAllow, Ops: []string{"host_user.show"}}}
	b := []Rule{{Effect: EffectAllow, Ops: []string{"host_user.show"}}, {Effect: EffectAllow, Ops: []string{"service.start", "service.stop"}, Selector: Selector{Attrs: map[string][]string{"name": {"a", "b"}}}}, {Effect: EffectAllow, Ops: []string{"host_user.show"}}}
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

// A public read is permitted by a role whose version lists it by name;
// a wildcard of service operations never covers one.
func TestRoleReadNeedsListing(t *testing.T) {
	s := Subject{User: "ops", Roles: []string{"svc"}}
	vs := []Version{{Role: "svc", Version: 3, Rules: []Rule{{Effect: EffectAllow, Ops: []string{"service.*"}}}}}
	if d, _ := Evaluate(Request{Subject: s, Op: "service.list", Class: RoleRead}, RoleGrants(vs)); d.Allow {
		t.Errorf("wildcard covered a public read: %+v", d)
	}
	vs[0].Rules = append(vs[0].Rules, Rule{Effect: EffectAllow, Ops: []string{"service.list"}})
	if d, _ := Evaluate(Request{Subject: s, Op: "service.list", Class: RoleRead}, RoleGrants(vs)); !d.Allow || d.Rule != "role/svc@3" {
		t.Errorf("listed public read: %+v", d)
	}
}
