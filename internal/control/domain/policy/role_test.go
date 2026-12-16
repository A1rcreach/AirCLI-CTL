package policy

import (
	"slices"
	"testing"
)

// memberTemplateDigest pins the managed template of role member: a change of
// the template is a deliberate change of this constant (and, on running
// systems, a notice to the administrators, never a silent new version).
const memberTemplateDigest = "94a25d4d41b76c0231244ea396563ca91f5650a7ce1e93944b2a36a74b723064"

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
	a := []Rule{{Ops: []string{"service.stop", "service.start", "service.stop"}, Selector: ServiceSelector{Names: []string{"b", "a"}}}, {Ops: []string{"host_user.show"}}}
	b := []Rule{{Ops: []string{"host_user.show"}}, {Ops: []string{"service.start", "service.stop"}, Selector: ServiceSelector{Names: []string{"a", "b"}}}, {Ops: []string{"host_user.show"}}}
	if Digest(a) != Digest(b) {
		t.Errorf("equal rules, different digests: %v %v", Canonical(a), Canonical(b))
	}
	if c := Canonical(a); len(c) != 2 || !slices.Equal(c[1].Ops, []string{"service.start", "service.stop"}) {
		t.Errorf("canonical %+v", c)
	}
	if Digest(a) == Digest(append(b, Rule{Ops: []string{"service.delete"}})) {
		t.Error("different rules, equal digests")
	}
}

// A public read is permitted by a role whose version lists it by name;
// a wildcard of service operations never covers one.
func TestRoleReadNeedsListing(t *testing.T) {
	s := Subject{User: "ops", Roles: []string{"svc"}}
	vs := []Version{{Role: "svc", Version: 3, Rules: []Rule{{Ops: []string{"service.*"}}}}}
	if d, _ := Evaluate(Request{Subject: s, Op: "service.list", Class: RoleRead}, vs); d.Allow {
		t.Errorf("wildcard covered a public read: %+v", d)
	}
	vs[0].Rules = append(vs[0].Rules, Rule{Ops: []string{"service.list"}})
	if d, _ := Evaluate(Request{Subject: s, Op: "service.list", Class: RoleRead}, vs); !d.Allow || d.Rule != "role/svc@3" {
		t.Errorf("listed public read: %+v", d)
	}
}
